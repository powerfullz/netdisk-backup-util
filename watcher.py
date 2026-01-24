from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from auth_flow import refresh_access_token_if_needed
from uploader import upload_file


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


def _to_remote_relative(root_dir: str, path: str) -> Optional[str]:
	try:
		rel_path = os.path.relpath(path, root_dir)
	except ValueError:
		return None
	if rel_path.startswith(".."):
		return None
	rel_path = rel_path.lstrip("./")
	return rel_path.replace(os.sep, "/") if rel_path else None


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
	def __init__(self, cfg: WatchConfig) -> None:
		super().__init__()
		self._cfg = cfg
		self._lock = threading.Lock()
		self._last_seen: Dict[str, Tuple[int, int]] = {}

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
		rel_remote = _to_remote_relative(self._cfg.watch_dir, path)
		if not rel_remote:
			return
		stable = _wait_for_stable_stat(path)
		if not stable:
			return
		with self._lock:
			if self._last_seen.get(path) == stable:
				return
			self._last_seen[path] = stable

		try:
			access_token = refresh_access_token_if_needed(
				self._cfg.client_id,
				self._cfg.client_secret,
				self._cfg.token_cache,
			)
			res = upload_file(
				self._cfg.app_name,
				access_token,
				path,
				rel_remote,
				chunk_size=self._cfg.chunk_size,
				encrypt=self._cfg.encrypt,
				password=self._cfg.password,
			)
			print(f"已上传: {path} -> {rel_remote}")
			if isinstance(res, dict) and res:
				print(res)
		except Exception as exc:  # pylint: disable=broad-except
			print(f"上传失败: {path} ({exc})")



def watch_directory(cfg: WatchConfig) -> None:
	watch_dir = os.path.abspath(cfg.watch_dir)
	if not os.path.isdir(watch_dir):
		raise SystemExit(f"监听目录不存在或不是目录：{watch_dir}")

	handler = _UploadEventHandler(cfg)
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
