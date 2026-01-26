from __future__ import annotations

import os
import threading
import time
import queue
import signal
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from dataclasses import dataclass
from typing import Dict, Optional, Tuple, Iterator

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from auth_flow import refresh_access_token_if_needed
from uploader import ensure_remote_dir, run_upload_tasks, upload_task_with_retry, UploadTask
from utils import (
    DEFAULT_STATE_PATH,
	DEFAULT_FAILED_UPLOADS_PATH,
	now_ts, load_state,
    write_json,
	record_failed_upload,
	remove_failed_upload,
	iter_files_fast,
	normalize_excludes,
	is_excluded,
	to_relative_path,
	to_remote_relative,
	wait_for_stable_stat,
	ensure_str_path,
	snapshot_state,
	summarize_api_result,
)

# 全局刷新令牌线程
_token_refresh_thread = None
_stop_refresh_event = threading.Event()


def start_token_refresh_thread(client_id: str, client_secret: str, token_cache: str):
    """启动后台定期刷新token的线程"""
    global _token_refresh_thread
    _stop_refresh_event.clear()
    def refresh_loop():
        while not _stop_refresh_event.is_set():
            try:
                # 每30分钟刷新一次，但实际刷新逻辑由refresh_access_token_if_needed内部决定
                refreshed_token = _refresh_token_with_retry(client_id, client_secret, token_cache)
                if refreshed_token:
                    print(f"Token 刷新成功，时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")
                else:
                    print(f"Token 仍有效，无需刷新，时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")
            except Exception as e:
                print(f"Token 刷新失败: {str(e)}")
            
            # 等待30分钟再下次刷新
            if _stop_refresh_event.wait(timeout=30 * 60):  # 30分钟
                break
    
    _token_refresh_thread = threading.Thread(target=refresh_loop, daemon=True)
    _token_refresh_thread.start()


def stop_token_refresh_thread():
    """停止后台刷新token的线程"""
    global _token_refresh_thread
    _stop_refresh_event.set()
    if _token_refresh_thread:
        _token_refresh_thread.join(timeout=5)  # 最多等待5秒
        _token_refresh_thread = None


def _refresh_token_with_retry(client_id: str, client_secret: str, token_cache: str, max_retries: int = 3):
    """带重试机制的token刷新"""
    for attempt in range(max_retries):
        try:
            return refresh_access_token_if_needed(client_id, client_secret, token_cache)
        except Exception as e:
            if attempt == max_retries - 1:  # 最后一次尝试
                raise e
            print(f"Token刷新失败，第{attempt + 1}次重试: {str(e)}")
            time.sleep(2 ** attempt)  # 指数退避
    return None


@dataclass(frozen=True)
class WatchConfig:
	app_name: str
	client_id: str
	client_secret: str
	token_cache: str
	watch_dir: str
	exclude: Tuple[str, ...] = ()
	chunk_size: int = 4 * 1024 * 1024
	encrypt: bool = False
	encrypt_filename: bool = False
	password: Optional[str] = None
	async_concurrency: int = 3
	state_path: str = DEFAULT_STATE_PATH
	failed_log_path: str = DEFAULT_FAILED_UPLOADS_PATH
	request_timeout: float = 60.0
	retry_times: int = 3
	retry_delay: float = 1.0
	batch_size: int = 5  # 批量上传的数量
	batch_delay: float = 2.0  # 批量上传延迟（秒）


# 全局上传任务队列和线程池
_batch_timer = None
_pending_events: Dict[str, UploadTask] = {}
_last_event_time: Dict[str, float] = {}
_failed_log_lock = threading.Lock()


def _build_watch_cfg(
	cfg: WatchConfig,
	watch_dir: str,
	excludes: Tuple[str, ...] = (),
	encrypt: bool | None = None,
	encrypt_filename: bool | None = None,
) -> WatchConfig:
	return WatchConfig(
		app_name=cfg.app_name,
		client_id=cfg.client_id,
		client_secret=cfg.client_secret,
		token_cache=cfg.token_cache,
		watch_dir=watch_dir,
		exclude=excludes,
		chunk_size=cfg.chunk_size,
		encrypt=encrypt if encrypt is not None else cfg.encrypt,
		encrypt_filename=encrypt_filename if encrypt_filename is not None else cfg.encrypt_filename,
		password=cfg.password,
		async_concurrency=cfg.async_concurrency,
		state_path=cfg.state_path,
		failed_log_path=cfg.failed_log_path,
		request_timeout=cfg.request_timeout,
		retry_times=cfg.retry_times,
		retry_delay=cfg.retry_delay,
		batch_size=cfg.batch_size,
		batch_delay=cfg.batch_delay,
	)


def _record_failed_upload(cfg: WatchConfig, task: UploadTask, exc: Exception) -> None:
	with _failed_log_lock:
		record_failed_upload(
			cfg.failed_log_path,
			local_path=task.local_path,
			remote_path=task.remote_path,
			rel_path=task.rel_path,
			encrypt=task.encrypt,
			encrypt_filename=task.encrypt_filename,
			mtime_ns=task.stable_info[0],
			size=task.stable_info[1],
			error=str(exc),
		)


def _clear_failed_upload(cfg: WatchConfig, task: UploadTask) -> None:
	with _failed_log_lock:
		remove_failed_upload(cfg.failed_log_path, task.local_path, task.remote_path)


@dataclass
class HandlerContext:
	cfg: WatchConfig
	lock: threading.Lock
	last_seen: Dict[str, Tuple[int, int]]
	state_lock: threading.Lock
	state: dict
	root_key: str
	base_remote: str
	state_queue: queue.Queue


def _handle_event(ctx: HandlerContext, event: FileSystemEvent) -> None:
	if event.is_directory:
		return
	path = ensure_str_path(event.src_path)
	if not os.path.isfile(path):
		return
	rel_path = to_relative_path(ctx.cfg.watch_dir, path)
	if not rel_path:
		return
	if is_excluded(rel_path, ctx.cfg.exclude):
		return
	stable = wait_for_stable_stat(path)
	if not stable:
		return
	with ctx.lock:
		if ctx.last_seen.get(path) == stable:
			return
		ctx.last_seen[path] = stable
	with ctx.state_lock:
		if _should_skip_upload(
			ctx.state,
			ctx.root_key,
			rel_path,
			stable,
			ctx.cfg.encrypt,
			ctx.cfg.encrypt_filename,
		):
			return

	# 添加到批量上传队列，而不是立即上传
	event_type = 'created' if hasattr(event, 'event_type') and event.event_type == 'created' else 'modified'
	_add_to_batch_upload(ctx, path, rel_path, stable, event_type)


def _make_event_handler(ctx: HandlerContext) -> FileSystemEventHandler:
	class _FunctionalHandler(FileSystemEventHandler):
		def on_created(self, event: FileSystemEvent) -> None:
			_handle_event(ctx, event)

		def on_modified(self, event: FileSystemEvent) -> None:
			_handle_event(ctx, event)

	return _FunctionalHandler()



def watch_directories(cfg: WatchConfig, mappings: list[tuple[str, str, Tuple[str, ...]]]) -> None:
	if not mappings:
		raise SystemExit("未提供任何需要监听的目录")

	state_path = cfg.state_path
	state = load_state(state_path)
	if not state.get("version"):
		state["version"] = 1

	state_lock = threading.Lock()

	# 创建状态更新队列和停止事件
	state_queue = queue.Queue()
	stop_event = threading.Event()
	contexts: list[HandlerContext] = []

	# 启动后台状态写入线程
	def state_writer():
		while not stop_event.is_set():
			try:
				# 等待状态更新，最多等待1秒
				item = state_queue.get(timeout=1)
				action, data = item
				if action == 'UPDATE_STATE':
					write_json(state_path, data)
					state_queue.task_done()
			except queue.Empty:
				# 超时，继续循环检查stop_event
				continue
			except Exception as e:
				print(f"状态写入出错: {e}")
				state_queue.task_done()
		# 处理队列中剩余的任务
		while not state_queue.empty():
			try:
				item = state_queue.get_nowait()
				action, data = item
				if action == 'UPDATE_STATE':
					write_json(state_path, data)
				state_queue.task_done()
			except queue.Empty:
				break
			except Exception as e:
				print(f"状态写入出错: {e}")

	state_writer_thread = threading.Thread(target=state_writer, daemon=True)
	state_writer_thread.start()

	# 启动token刷新线程
	start_token_refresh_thread(cfg.client_id, cfg.client_secret, cfg.token_cache)

	observers = []

	def _handle_stop_signal(signum, frame) -> None:
		if not stop_event.is_set():
			print("收到停止信号，正在退出...")
		stop_event.set()

	try:
		signal.signal(signal.SIGTERM, _handle_stop_signal)
		signal.signal(signal.SIGINT, _handle_stop_signal)
	except Exception:
		# 某些平台/线程环境下不允许设置信号处理器
		pass
	try:
		for watch_dir, base_remote, excludes, m_encrypt, m_encrypt_fn in mappings:
			abs_dir = os.path.abspath(watch_dir)
			if not os.path.isdir(abs_dir):
				raise SystemExit(f"监听目录不存在或不是目录：{abs_dir}")
			remote_base = base_remote or os.path.basename(os.path.normpath(abs_dir))
			root_key = abs_dir
			
			do_encrypt = m_encrypt or cfg.encrypt
			do_encrypt_fn = m_encrypt_fn or cfg.encrypt_filename
			
			root_state = _ensure_root_state(state, root_key, remote_base, do_encrypt)
			normalized_excludes = normalize_excludes(abs_dir, list(excludes))
			mapping_cfg = _build_watch_cfg(cfg, abs_dir, normalized_excludes, do_encrypt, do_encrypt_fn)

			_initial_full_sync(mapping_cfg, abs_dir, remote_base, state, root_key, root_state, state_path, state_queue, state_lock)

			ctx = HandlerContext(
				cfg=mapping_cfg,
				lock=threading.Lock(),
				last_seen={},
				state_lock=state_lock,
				state=state,
				root_key=root_key,
				base_remote=remote_base,
				state_queue=state_queue,
			)
			contexts.append(ctx)
			handler = _make_event_handler(ctx)
			observer = Observer()
			observer.schedule(handler, abs_dir, recursive=True)
			observer.start()
			observers.append(observer)
			print(f"开始监听: {abs_dir} -> {remote_base}")

		print("新增或修改文件将触发上传；删除事件将被忽略。")
		while not stop_event.is_set():
			time.sleep(0.5)
	except KeyboardInterrupt:
		print("停止监听。")
		stop_event.set()
	finally:
		# 尝试处理剩余批次
		for ctx in contexts:
			try:
				process_current_batch(ctx)
			except Exception:
				pass
		global _batch_timer
		if _batch_timer:
			try:
				_batch_timer.cancel()
			except Exception:
				pass
			_batch_timer = None
		for observer in observers:
			observer.stop()
		for observer in observers:
			observer.join()
		# 设置停止事件，等待状态写入线程结束
		stop_event.set()
		state_queue.join()  # 等待所有任务完成
		state_writer_thread.join(timeout=2)  # 等待线程结束
		# 停止token刷新线程
		stop_token_refresh_thread()


def watch_directory(cfg: WatchConfig) -> None:
	watch_directories(cfg, [(cfg.watch_dir, "", tuple())])


def _ensure_root_state(state: dict, root_key: str, base_remote: str, encrypt: bool) -> dict:
	roots = state.setdefault("roots", {})
	root_state = roots.get(root_key)
	if not isinstance(root_state, dict):
		root_state = {}
		roots[root_key] = root_state
	root_state.setdefault("files", {})
	root_state.setdefault("initialized", False)
	root_state["remote_base"] = base_remote
	root_state["encrypt"] = bool(encrypt)
	return root_state


def _should_skip_upload(
	state: dict,
	root_key: str,
	rel_path: str,
	stable: Tuple[int, int],
	encrypt: bool,
	encrypt_filename: bool,
) -> bool:
	root_state = state.get("roots", {}).get(root_key)
	if not isinstance(root_state, dict):
		return False
	files = root_state.get("files", {})
	if not isinstance(files, dict):
		return False
	info = files.get(rel_path)
	if not isinstance(info, dict):
		return False
	return (
		int(info.get("mtime_ns") or 0) == stable[0]
		and int(info.get("size") or -1) == stable[1]
		and bool(info.get("encrypted")) == bool(encrypt)
		and bool(info.get("encrypt_filename")) == bool(encrypt_filename)
	)


def _update_state(
	state: dict,
	root_key: str,
	rel_path: str,
	stable: Tuple[int, int],
	encrypt: bool,
	encrypt_filename: bool,
) -> None:
	base_remote = state.get("roots", {}).get(root_key, {}).get("remote_base", "")
	root_state = _ensure_root_state(state, root_key, base_remote, encrypt)
	files = root_state.setdefault("files", {})
	files[rel_path] = {
		"mtime_ns": stable[0],
		"size": stable[1],
		"encrypted": bool(encrypt),
		"encrypt_filename": bool(encrypt_filename),
		"updated_at": now_ts(),
	}
	root_state["updated_at"] = now_ts()


def _initial_full_sync(
	cfg: WatchConfig,
	watch_dir: str,
	base_remote: str,
	state: dict,
	root_key: str,
	root_state: dict,
	state_path: str,
	state_queue: queue.Queue,
	state_lock: threading.Lock,
) -> None:
	access_token = refresh_access_token_if_needed(
		cfg.client_id,
		cfg.client_secret,
		cfg.token_cache,
	)
	ensure_remote_dir(
		cfg.app_name,
		access_token,
		base_remote,
		request_timeout=cfg.request_timeout,
	)
	if root_state.get("initialized"):
		return

	print(f"开始首次全量备份: {watch_dir}")

	# 边遍历边提交上传任务，避免一次性收集全部文件
	try:
		pending = set()
		max_workers = max(cfg.async_concurrency, 1)
		max_pending = max_workers * 4
		uploaded_count = 0
		
		def _handle_future(fut, task: UploadTask) -> None:
			nonlocal uploaded_count
			try:
				res = fut.result()
				with state_lock:
					_update_state(
						state,
						root_key,
						task.rel_path,
						task.stable_info,
						task.encrypt,
						task.encrypt_filename,
					)
					snapshot = snapshot_state(state)
					state_queue.put(('UPDATE_STATE', snapshot))
				_clear_failed_upload(cfg, task)
				uploaded_count += 1
				print(f"已上传: {task.local_path} -> {task.remote_path}")
				if isinstance(res, dict) and res:
					print(f"上传结果：{summarize_api_result(res)}")
			except Exception as exc:
				print(f"首次全量上传失败: {task.local_path} ({exc})")
				_record_failed_upload(cfg, task, exc)

		with ThreadPoolExecutor(max_workers=max_workers) as executor:
			for local_path, rel_path in iter_files_fast(watch_dir, cfg.exclude):
				stable = wait_for_stable_stat(local_path)
				if not stable:
					continue
				if _should_skip_upload(state, root_key, rel_path, stable, cfg.encrypt, cfg.encrypt_filename):
					continue
				remote_rel = f"{base_remote}/{rel_path}" if base_remote else rel_path
				task = UploadTask(
					local_path=local_path,
					remote_path=remote_rel,
					rel_path=rel_path,
					stable_info=stable,
					encrypt=cfg.encrypt,
					encrypt_filename=cfg.encrypt_filename,
					timestamp=time.time(),
					event_type='created'
				)
				fut = executor.submit(upload_task_with_retry, cfg, access_token, task)
				pending.add((fut, task))
				if len(pending) >= max_pending:
					done, _ = wait([p[0] for p in pending], return_when=FIRST_COMPLETED)
					for done_fut in done:
						for item in list(pending):
							if item[0] is done_fut:
								pending.remove(item)
								_handle_future(done_fut, item[1])
								break

			for fut, task in list(pending):
				_handle_future(fut, task)
			pending.clear()

		if uploaded_count:
			print(f"首次全量上传完成，共上传 {uploaded_count} 个文件")
	except KeyboardInterrupt:
		print("检测到中断，停止首次全量上传。")
		raise

	root_state["initialized"] = True
	root_state["updated_at"] = now_ts()
	# 将状态更新加入队列，而不是立即写入磁盘
	with state_lock:
		snapshot = snapshot_state(state)
		state_queue.put(('UPDATE_STATE', snapshot))


def _add_to_batch_upload(ctx: HandlerContext, path: str, rel_path: str, stable: Tuple[int, int], event_type: str = 'modified') -> None:
	"""将上传任务添加到批处理队列"""
	global _pending_events, _last_event_time
	
	# 更新最后事件时间
	_last_event_time[path] = time.time()
	
	# 创建上传任务
	rel_remote = to_remote_relative(ctx.cfg.watch_dir, ctx.base_remote, path)
	if not rel_remote:
		return
	
	# 更新待处理事件
	_pending_events[path] = UploadTask(
		local_path=path,
		remote_path=rel_remote,
		rel_path=rel_path,
		stable_info=stable,
		encrypt=ctx.cfg.encrypt,
		encrypt_filename=ctx.cfg.encrypt_filename,
		timestamp=time.time(),
		event_type=event_type
	)
	
	# 如果已经有计时器，则重置它；否则启动新的计时器
	global _batch_timer
	if _batch_timer:
		_batch_timer.cancel()
	
	def process_batch():
		global _pending_events
		process_current_batch(ctx)
	
	_cfg = ctx.cfg
	_batch_timer = threading.Timer(_cfg.batch_delay, process_batch)
	_batch_timer.start()


def process_current_batch(ctx: HandlerContext) -> None:
	"""处理当前批次的上传任务"""
	global _pending_events
	
	if not _pending_events:
		return
	
	# 过滤掉最近有更新的文件
	current_time = time.time()
	cfg = ctx.cfg
	valid_events = {
		path: task for path, task in _pending_events.items()
		if current_time - _last_event_time.get(path, 0) >= cfg.batch_delay
	}
	
	if not valid_events:
		return
	
	# 清空待处理事件队列中已处理的事件
	for path in valid_events.keys():
		_pending_events.pop(path, None)
	
	# 准备批量上传任务
	upload_tasks = list(valid_events.values())
	
	# 限制批量大小
	if len(upload_tasks) > cfg.batch_size:
		upload_tasks = upload_tasks[:cfg.batch_size]
	
	# 开始批量上传
	access_token = refresh_access_token_if_needed(
		cfg.client_id,
		cfg.client_secret,
		cfg.token_cache,
	)
	
	def _on_success(task: UploadTask, res: dict) -> None:
		with ctx.state_lock:
			_update_state(
				ctx.state,
				ctx.root_key,
				task.rel_path,
				task.stable_info,
				task.encrypt,
				task.encrypt_filename,
			)
			snapshot = snapshot_state(ctx.state)
			ctx.state_queue.put(('UPDATE_STATE', snapshot))
		_clear_failed_upload(ctx.cfg, task)
		print(f"已上传: {task.local_path} -> {task.remote_path}")
		if isinstance(res, dict) and res:
			print(f"上传结果：{summarize_api_result(res)}")

	def _on_failure(task: UploadTask, exc: Exception) -> None:
		print(f"上传失败: {task.local_path} ({exc})")
		_record_failed_upload(ctx.cfg, task, exc)

	run_upload_tasks(
		cfg,
		access_token,
		upload_tasks,
		on_success=_on_success,
		on_failure=_on_failure,
	)
