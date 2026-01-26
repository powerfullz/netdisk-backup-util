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
from uploader import ensure_remote_dir, upload_file
from utils import (
    DEFAULT_STATE_PATH,
	DEFAULT_FAILED_UPLOADS_PATH,
	now_ts, load_state,
    write_json,
	record_failed_upload,
	remove_failed_upload,
    _to_relative_path,
    _to_remote_relative,
    _wait_for_stable_stat,
    _ensure_str_path,
	_snapshot_state,
	is_timeout_error,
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
	password: Optional[str] = None
	async_concurrency: int = 3
	state_path: str = DEFAULT_STATE_PATH
	failed_log_path: str = DEFAULT_FAILED_UPLOADS_PATH
	request_timeout: float = 60.0
	retry_times: int = 3
	retry_delay: float = 1.0
	batch_size: int = 5  # 批量上传的数量
	batch_delay: float = 2.0  # 批量上传延迟（秒）


@dataclass(frozen=True)
class UploadTask:
	local_path: str
	remote_path: str
	rel_path: str
	stable_info: Tuple[int, int]
	encrypt: bool
	timestamp: float
	event_type: str


# 全局上传任务队列和线程池
_batch_timer = None
_pending_events: Dict[str, UploadTask] = {}
_last_event_time: Dict[str, float] = {}
_failed_log_lock = threading.Lock()


def _normalize_exclude_item(watch_dir: str, raw_item: str) -> Optional[str]:
	item = (raw_item or "").strip()
	if not item:
		return None
	item = item.replace("\\", "/")
	if os.path.isabs(item):
		return _to_relative_path(watch_dir, item)
	while item.startswith("./") or item.startswith(".\\"):
		item = item[2:]
	item = item.replace("\\", "/")
	base = os.path.basename(os.path.normpath(watch_dir)).replace("\\", "/")
	item_cmp = item.lower() if os.name == "nt" else item
	base_cmp = base.lower() if os.name == "nt" else base
	if base and (item_cmp == base_cmp or item_cmp.startswith(base_cmp + "/")):
		item = item[len(base):].lstrip("/")
	return item or None


def _normalize_excludes(watch_dir: str, excludes: Tuple[str, ...] | list[str]) -> Tuple[str, ...]:
	seen: set[str] = set()
	items: list[str] = []
	for raw in excludes:
		normalized = _normalize_exclude_item(watch_dir, raw)
		if not normalized:
			continue
		normalized = normalized.strip("/")
		if normalized and normalized not in seen:
			seen.add(normalized)
			items.append(normalized)
	return tuple(items)


def _is_excluded(rel_path: str, excludes: Tuple[str, ...]) -> bool:
	if not rel_path or not excludes:
		return False
	path = rel_path.replace("\\", "/").strip("/")
	for ex in excludes:
		if not ex:
			continue
		if path == ex:
			return True
		if path.startswith(ex + "/"):
			return True
	return False


def _iter_files_fast(watch_dir: str, excludes: Tuple[str, ...]) -> Iterator[Tuple[str, str]]:
	stack: list[Tuple[str, str]] = [(watch_dir, "")]
	while stack:
		abs_dir, rel_dir = stack.pop()
		try:
			with os.scandir(abs_dir) as it:
				for entry in it:
					name = entry.name
					if not name or name in (".", ".."):
						continue
					rel_path = f"{rel_dir}/{name}" if rel_dir else name
					rel_path = rel_path.replace("\\", "/")
					if entry.is_dir(follow_symlinks=False):
						if _is_excluded(rel_path, excludes):
							continue
						stack.append((entry.path, rel_path))
						continue
					if entry.is_file(follow_symlinks=False):
						if _is_excluded(rel_path, excludes):
							continue
						yield entry.path, rel_path
		except PermissionError:
			continue


def _build_watch_cfg(cfg: WatchConfig, watch_dir: str, excludes: Tuple[str, ...] = ()) -> WatchConfig:
	return WatchConfig(
		app_name=cfg.app_name,
		client_id=cfg.client_id,
		client_secret=cfg.client_secret,
		token_cache=cfg.token_cache,
		watch_dir=watch_dir,
		exclude=excludes,
		chunk_size=cfg.chunk_size,
		encrypt=cfg.encrypt,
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
	path = _ensure_str_path(event.src_path)
	if not os.path.isfile(path):
		return
	rel_path = _to_relative_path(ctx.cfg.watch_dir, path)
	if not rel_path:
		return
	if _is_excluded(rel_path, ctx.cfg.exclude):
		return
	stable = _wait_for_stable_stat(path)
	if not stable:
		return
	with ctx.lock:
		if ctx.last_seen.get(path) == stable:
			return
		ctx.last_seen[path] = stable
	with ctx.state_lock:
		if _should_skip_upload(ctx.state, ctx.root_key, rel_path, stable, ctx.cfg.encrypt):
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
			print("收到停止信号，正在优雅退出...")
		stop_event.set()

	try:
		signal.signal(signal.SIGTERM, _handle_stop_signal)
		signal.signal(signal.SIGINT, _handle_stop_signal)
	except Exception:
		# 某些平台/线程环境下不允许设置信号处理器
		pass
	try:
		for watch_dir, base_remote, excludes in mappings:
			abs_dir = os.path.abspath(watch_dir)
			if not os.path.isdir(abs_dir):
				raise SystemExit(f"监听目录不存在或不是目录：{abs_dir}")
			remote_base = base_remote or os.path.basename(os.path.normpath(abs_dir))
			root_key = abs_dir
			root_state = _ensure_root_state(state, root_key, remote_base, cfg.encrypt)
			normalized_excludes = _normalize_excludes(abs_dir, list(excludes))
			mapping_cfg = _build_watch_cfg(cfg, abs_dir, normalized_excludes)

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
	)


def _update_state(
	state: dict,
	root_key: str,
	rel_path: str,
	stable: Tuple[int, int],
	encrypt: bool,
) -> None:
	base_remote = state.get("roots", {}).get(root_key, {}).get("remote_base", "")
	root_state = _ensure_root_state(state, root_key, base_remote, encrypt)
	files = root_state.setdefault("files", {})
	files[rel_path] = {
		"mtime_ns": stable[0],
		"size": stable[1],
		"encrypted": bool(encrypt),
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
					_update_state(state, root_key, task.rel_path, task.stable_info, task.encrypt)
					snapshot = _snapshot_state(state)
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
			for local_path, rel_path in _iter_files_fast(watch_dir, cfg.exclude):
				stable = _wait_for_stable_stat(local_path)
				if not stable:
					continue
				if _should_skip_upload(state, root_key, rel_path, stable, cfg.encrypt):
					continue
				remote_rel = f"{base_remote}/{rel_path}" if base_remote else rel_path
				task = UploadTask(
					local_path=local_path,
					remote_path=remote_rel,
					rel_path=rel_path,
					stable_info=stable,
					encrypt=cfg.encrypt,
					timestamp=time.time(),
					event_type='created'
				)
				fut = executor.submit(_upload_single_file_with_retry, cfg, access_token, task)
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
		snapshot = _snapshot_state(state)
		state_queue.put(('UPDATE_STATE', snapshot))


def _add_to_batch_upload(ctx: HandlerContext, path: str, rel_path: str, stable: Tuple[int, int], event_type: str = 'modified') -> None:
	"""将上传任务添加到批处理队列"""
	global _pending_events, _last_event_time
	
	# 更新最后事件时间
	_last_event_time[path] = time.time()
	
	# 创建上传任务
	rel_remote = _to_remote_relative(ctx.cfg.watch_dir, ctx.base_remote, path)
	if not rel_remote:
		return
	
	# 更新待处理事件
	_pending_events[path] = UploadTask(
		local_path=path,
		remote_path=rel_remote,
		rel_path=rel_path,
		stable_info=stable,
		encrypt=ctx.cfg.encrypt,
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
	
	# 使用线程池并发上传
	with ThreadPoolExecutor(max_workers=min(len(upload_tasks), cfg.async_concurrency)) as executor:
		future_to_task = {
			executor.submit(_upload_single_file_with_retry, cfg, access_token, task): task
			for task in upload_tasks
		}
		
		for future in as_completed(future_to_task):
			task = future_to_task[future]
			try:
				res = future.result()
				with ctx.state_lock:
					_update_state(ctx.state, ctx.root_key, task.rel_path, task.stable_info, task.encrypt)
					snapshot = _snapshot_state(ctx.state)
					ctx.state_queue.put(('UPDATE_STATE', snapshot))
				_clear_failed_upload(ctx.cfg, task)
				print(f"已上传: {task.local_path} -> {task.remote_path}")
				if isinstance(res, dict) and res:
					print(f"上传结果：{summarize_api_result(res)}")
			except Exception as exc:
				print(f"上传失败: {task.local_path} ({exc})")
				_record_failed_upload(ctx.cfg, task, exc)


def _upload_single_file_with_retry(cfg: WatchConfig, access_token: str, task: UploadTask):
	"""带重试机制的单文件上传"""
	return _upload_with_retry(cfg, access_token, task.local_path, task.remote_path)


def batch_upload_files(
	cfg: WatchConfig,
	file_list,
	state,
	root_key,
	state_queue,
	state_lock: threading.Lock,
	base_remote: str = "",
):
	"""批量上传文件列表"""
	access_token = refresh_access_token_if_needed(
		cfg.client_id,
		cfg.client_secret,
		cfg.token_cache,
	)
	
	# 准备上传任务
	upload_tasks = []
	for local_path, rel_path, stable in file_list:
		remote_rel = f"{base_remote}/{rel_path}" if base_remote else rel_path
		task = UploadTask(
			local_path=local_path,
			remote_path=remote_rel,
			rel_path=rel_path,
			stable_info=stable,
			encrypt=cfg.encrypt,
			timestamp=time.time(),
			event_type='created'
		)
		upload_tasks.append(task)
	
	# 使用线程池并发上传
	with ThreadPoolExecutor(max_workers=min(len(upload_tasks), cfg.async_concurrency)) as executor:
		future_to_task = {
			executor.submit(_upload_single_file_with_retry, cfg, access_token, task): task
			for task in upload_tasks
		}
		
		for future in as_completed(future_to_task):
			task = future_to_task[future]
			try:
				res = future.result()
				with state_lock:
					_update_state(state, root_key, task.rel_path, task.stable_info, task.encrypt)
					snapshot = _snapshot_state(state)
					state_queue.put(('UPDATE_STATE', snapshot))
				_clear_failed_upload(cfg, task)
				print(f"已上传: {task.local_path} -> {task.remote_path}")
				if isinstance(res, dict) and res:
					print(f"上传结果：{summarize_api_result(res)}")
			except Exception as exc:
				print(f"上传失败: {task.local_path} ({exc})")
				_record_failed_upload(cfg, task, exc)


def _upload_with_retry(
	cfg: WatchConfig,
	access_token: str,
	local_path: str,
	remote_path: str,
) -> dict:
	last_exc: Exception | None = None
	for attempt in range(1, max(cfg.retry_times, 1) + 1):
		try:
			return upload_file(
				cfg.app_name,
				access_token,
				local_path,
				remote_path,
				chunk_size=cfg.chunk_size,
				encrypt=cfg.encrypt,
				password=cfg.password,
				request_timeout=cfg.request_timeout,
				async_concurrency=cfg.async_concurrency,
			)
		except KeyboardInterrupt:
			print("检测到中断，停止上传。")
			raise
		except Exception as exc:  # pylint: disable=broad-except
			last_exc = exc
			if not is_timeout_error(exc) or attempt >= cfg.retry_times:
				break
			print(f"上传超时，准备重试（{attempt}/{cfg.retry_times}）：{local_path}")
			time.sleep(max(cfg.retry_delay, 0.1) * attempt)

	if last_exc is not None:
		raise last_exc
	return {}
