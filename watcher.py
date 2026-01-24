from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from auth_flow import refresh_access_token_if_needed
from uploader import ensure_remote_dir, upload_file
from utils import DEFAULT_STATE_PATH, now_ts, read_json, write_json


@dataclass(frozen=True)
class WatchConfig:
	app_name: str
	client_id: str
	client_secret: str
	token_cache: str
	watch_dir: str
	chunk_size: int = 4 * 1024 * 1024
	encrypt: bool = False
	password: Optional[str] = None
	state_path: str = DEFAULT_STATE_PATH
	request_timeout: float = 60.0
	retry_times: int = 3
	retry_delay: float = 1.0


def _to_relative_path(root_dir: str, path: str) -> Optional[str]:
	try:
		rel_path = os.path.relpath(path, root_dir)
	except ValueError:
		return None
	if rel_path.startswith(".."):
		return None
	rel_path = rel_path.lstrip("./")
	return rel_path.replace(os.sep, "/") if rel_path else None


def _to_remote_relative(root_dir: str, base_remote: str, path: str) -> Optional[str]:
	rel_path = _to_relative_path(root_dir, path)
	if not rel_path:
		return None
	return f"{base_remote}/{rel_path}" if base_remote else rel_path


def _wait_for_stable_stat(path: str, *, attempts: int = 3, delay: float = 0.3) -> Optional[Tuple[int, int]]:
	last: Optional[Tuple[int, int]] = None
	for _ in range(attempts):
		try:
			st = os.stat(path)
		except FileNotFoundError:
			return None
		current = (int(st.st_mtime_ns), int(st.st_size))
		if current == last:
			return current
		last = current
		time.sleep(delay)
	return last


class _UploadEventHandler(FileSystemEventHandler):
	def __init__(
		self,
		cfg: WatchConfig,
		*,
		state_path: str,
		state: dict,
		root_key: str,
		base_remote: str,
	) -> None:
		super().__init__()
		self._cfg = cfg
		self._lock = threading.Lock()
		self._last_seen: Dict[str, Tuple[int, int]] = {}
		self._state_lock = threading.Lock()
		self._state_path = state_path
		self._state = state
		self._root_key = root_key
		self._base_remote = base_remote

	def on_created(self, event: FileSystemEvent) -> None:
		self._handle_event(event)

	def on_modified(self, event: FileSystemEvent) -> None:
		self._handle_event(event)

	def _handle_event(self, event: FileSystemEvent) -> None:
		if event.is_directory:
			return
		path = event.src_path
		if not os.path.isfile(path):
			return
		rel_path = _to_relative_path(self._cfg.watch_dir, path)
		if not rel_path:
			return
		stable = _wait_for_stable_stat(path)
		if not stable:
			return
		with self._lock:
			if self._last_seen.get(path) == stable:
				return
			self._last_seen[path] = stable
		with self._state_lock:
			if _should_skip_upload(self._state, self._root_key, rel_path, stable, self._cfg.encrypt):
				return

		rel_remote = _to_remote_relative(self._cfg.watch_dir, self._base_remote, path)
		if not rel_remote:
			return

		try:
			access_token = refresh_access_token_if_needed(
				self._cfg.client_id,
				self._cfg.client_secret,
				self._cfg.token_cache,
			)
			res = _upload_with_retry(
				self._cfg,
				access_token,
				path,
				rel_remote,
			)
			with self._state_lock:
				_update_state(self._state, self._root_key, rel_path, stable, self._cfg.encrypt)
				write_json(self._state_path, self._state)
			print(f"已上传: {path} -> {rel_remote}")
			if isinstance(res, dict) and res:
				print(res)
		except Exception as exc:  # pylint: disable=broad-except
			print(f"上传失败: {path} ({exc})")



def watch_directory(cfg: WatchConfig) -> None:
	watch_dir = os.path.abspath(cfg.watch_dir)
	if not os.path.isdir(watch_dir):
		raise SystemExit(f"监听目录不存在或不是目录：{watch_dir}")
	base_remote = os.path.basename(os.path.normpath(watch_dir))
	state_path = cfg.state_path
	state = _load_state(state_path)
	root_key = watch_dir
	root_state = _ensure_root_state(state, root_key, base_remote, cfg.encrypt)
	if not state.get("version"):
		state["version"] = 1

	_initial_full_sync(cfg, watch_dir, base_remote, state, root_key, root_state, state_path)

	handler = _UploadEventHandler(
		cfg,
		state_path=state_path,
		state=state,
		root_key=root_key,
		base_remote=base_remote,
	)
	observer = Observer()
	observer.schedule(handler, watch_dir, recursive=True)
	observer.start()
	print(f"开始监听: {watch_dir}")
	print("新增或修改文件将触发上传；删除事件将被忽略。")

	try:
		while True:
			time.sleep(1)
	except KeyboardInterrupt:
		print("停止监听。")
	finally:
		observer.stop()
		observer.join()


def _load_state(path: str) -> dict:
	state = read_json(path)
	return state if isinstance(state, dict) else {}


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
	try:
		for dirpath, _, filenames in os.walk(watch_dir):
			for name in filenames:
				local_path = os.path.join(dirpath, name)
				rel_path = _to_relative_path(watch_dir, local_path)
				if not rel_path:
					continue
				stable = _wait_for_stable_stat(local_path)
				if not stable:
					continue
				if _should_skip_upload(state, root_key, rel_path, stable, cfg.encrypt):
					continue
				remote_rel = f"{base_remote}/{rel_path}" if base_remote else rel_path
				try:
					res = _upload_with_retry(
						cfg,
						access_token,
						local_path,
						remote_rel,
					)
					_update_state(state, root_key, rel_path, stable, cfg.encrypt)
					write_json(state_path, state)
					print(f"已上传: {local_path} -> {remote_rel}")
					if isinstance(res, dict) and res:
						print(res)
				except Exception as exc:  # pylint: disable=broad-except
					print(f"首次全量上传失败: {local_path} ({exc})")
	except KeyboardInterrupt:
		print("检测到中断，停止首次全量上传。")
		raise

	root_state["initialized"] = True
	root_state["updated_at"] = now_ts()
	write_json(state_path, state)


def _is_timeout_error(exc: Exception) -> bool:
	msg = str(exc).lower()
	if "timeout" in msg or "timed out" in msg:
		return True
	if isinstance(exc, TimeoutError):
		return True
	return False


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
			)
		except KeyboardInterrupt:
			print("检测到中断，停止上传。")
			raise
		except Exception as exc:  # pylint: disable=broad-except
			last_exc = exc
			if not _is_timeout_error(exc) or attempt >= cfg.retry_times:
				break
			print(f"上传超时，准备重试（{attempt}/{cfg.retry_times}）：{local_path}")
			time.sleep(max(cfg.retry_delay, 0.1) * attempt)

	if last_exc is not None:
		raise last_exc
	return {}
