from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import time
from typing import Iterable, Optional, Tuple

DEFAULT_STATE_PATH = "./data/netdisk_backup_state.json"
DEFAULT_FAILED_UPLOADS_PATH = "./data/failed_uploads.json"


def now_ts() -> int:
	"""返回当前 Unix 时间戳（秒）。"""
	return int(time.time())


def load_env(name: str) -> str:
	"""加载环境变量并去除首尾空白；不存在时返回空字符串。"""
	return (os.getenv(name) or "").strip()


def read_json(path: str) -> dict:
	"""读取 JSON 文件并返回 dict；失败时返回空 dict。"""
	try:
		with open(path, "r", encoding="utf-8") as f:
			data = json.load(f)
		return data if isinstance(data, dict) else {}
	except FileNotFoundError:
		return {}
	except Exception:
		return {}


def load_state(path: str) -> dict:
	"""读取状态文件并保证返回 dict。"""
	state = read_json(path)
	return state if isinstance(state, dict) else {}


def load_failed_uploads(path: str) -> dict:
	"""读取失败上传记录并保证返回标准结构。"""
	data = read_json(path)
	if not isinstance(data, dict):
		data = {}
	items = data.get("items")
	if not isinstance(items, dict):
		items = {}
	data["items"] = items
	data.setdefault("version", 1)
	return data


def failed_upload_key(local_path: str, remote_path: str) -> str:
	return f"{local_path}|{remote_path}"


def record_failed_upload(
	path: str,
	*,
	local_path: str,
	remote_path: str,
	rel_path: str,
	encrypt: bool,
	encrypt_filename: bool = False,
	mtime_ns: int,
	size: int,
	error: str,
) -> None:
	"""记录失败上传条目（存在则累加 attempts）。"""
	data = load_failed_uploads(path)
	items = data["items"]
	key = failed_upload_key(local_path, remote_path)
	prev = items.get(key) if isinstance(items, dict) else None
	attempts = int(prev.get("attempts") or 0) + 1 if isinstance(prev, dict) else 1
	first_failed_at = (
		int(prev.get("first_failed_at") or 0) if isinstance(prev, dict) else 0
	)
	if not first_failed_at:
		first_failed_at = now_ts()
	items[key] = {
		"local_path": local_path,
		"remote_path": remote_path,
		"rel_path": rel_path,
		"encrypt": bool(encrypt),
		"encrypt_filename": bool(encrypt_filename),
		"mtime_ns": int(mtime_ns),
		"size": int(size),
		"attempts": attempts,
		"last_error": str(error),
		"first_failed_at": first_failed_at,
		"updated_at": now_ts(),
	}
	write_json(path, data)


def remove_failed_upload(path: str, local_path: str, remote_path: str) -> bool:
	"""移除失败记录；若有变更则返回 True。"""
	data = load_failed_uploads(path)
	items = data.get("items")
	if not isinstance(items, dict):
		return False
	key = failed_upload_key(local_path, remote_path)
	if key not in items:
		return False
	items.pop(key, None)
	write_json(path, data)
	return True


def iter_failed_upload_items(path: str) -> list[dict]:
	"""返回失败上传条目列表。"""
	data = load_failed_uploads(path)
	items = data.get("items")
	if not isinstance(items, dict):
		return []
	return list(items.values())


def load_json_config(path: str) -> dict:
	"""加载 JSON 配置文件；支持顶层 dict 或 list。"""
	if not path:
		return {}
	_, ext = os.path.splitext(path.lower())
	if ext and ext != ".json":
		raise SystemExit(f"不支持的配置文件类型：{path}（仅支持 .json）")
	try:
		with open(path, "r", encoding="utf-8") as f:
			data = json.load(f)
	except FileNotFoundError:
		return {}
	except Exception as exc:
		raise SystemExit(f"读取配置失败：{path} ({exc})") from exc
	if isinstance(data, dict):
		return data
	if isinstance(data, list):
		return {"watch": data}
	return {}

def to_relative_path(root_dir: str, path: str) -> Optional[str]:
	try:
		rel_path = os.path.relpath(path, root_dir)
	except ValueError:
		return None
	if rel_path.startswith(".."):
		return None
	rel_path = rel_path.lstrip("./")
	return rel_path.replace(os.sep, "/") if rel_path else None


def normalize_exclude_item(watch_dir: str, raw_item: str) -> Optional[str]:
	item = (raw_item or "").strip()
	if not item:
		return None
	item = item.replace("\\", "/")
	if os.path.isabs(item):
		item = to_relative_path(watch_dir, item) or item
	while item.startswith("./") or item.startswith(".\\"):
		item = item[2:]
	item = item.replace("\\", "/")
	base = os.path.basename(os.path.normpath(watch_dir)).replace("\\", "/")
	item_cmp = item.lower() if os.name == "nt" else item
	base_cmp = base.lower() if os.name == "nt" else base
	if base and (item_cmp == base_cmp or item_cmp.startswith(base_cmp + "/")):
		item = item[len(base):].lstrip("/")
	return item or None


def normalize_excludes(watch_dir: str, excludes: Iterable[str]) -> Tuple[str, ...]:
	seen: set[str] = set()
	items: list[str] = []
	for raw in excludes:
		normalized = normalize_exclude_item(watch_dir, raw)
		if not normalized:
			continue
		normalized = normalized.strip("/")
		if normalized and normalized not in seen:
			seen.add(normalized)
			items.append(normalized)
	return tuple(items)


def is_excluded(rel_path: str, excludes: Tuple[str, ...]) -> bool:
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


def iter_files_fast(watch_dir: str, excludes: Tuple[str, ...]) -> Iterable[Tuple[str, str]]:
	stack: list[Tuple[str, str]] = [(watch_dir, "")]
	while stack:
		abs_dir, rel_dir = stack.pop()
		try:
			with os.scandir(abs_dir) as it:
				for entry in it:
					name = entry.name
					if not name or name in (".", ".."):  # pragma: no cover
						continue
					rel_path = f"{rel_dir}/{name}" if rel_dir else name
					rel_path = rel_path.replace("\\", "/")
					if entry.is_dir(follow_symlinks=False):
						if is_excluded(rel_path, excludes):
							continue
						stack.append((entry.path, rel_path))
						continue
					if entry.is_file(follow_symlinks=False):
						if is_excluded(rel_path, excludes):
							continue
						yield entry.path, rel_path
		except PermissionError:
			continue


def to_remote_relative(root_dir: str, base_remote: str, path: str) -> Optional[str]:
	rel_path = to_relative_path(root_dir, path)
	if not rel_path:
		return None
	return f"{base_remote}/{rel_path}" if base_remote else rel_path


def wait_for_stable_stat(path: str, *, attempts: int = 3, delay: float = 0.3) -> Optional[Tuple[int, int]]:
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


def ensure_str_path(
	path: str | bytes | bytearray | memoryview | os.PathLike[str] | os.PathLike[bytes],
) -> str:
	path = os.fspath(path)
	if isinstance(path, str):
		return path
	# watchdog may provide bytes/bytearray/memoryview; normalize to bytes then decode
	return bytes(path).decode(encoding=sys.getfilesystemencoding(), errors="surrogateescape")


def ensure_parent_dir(path: str) -> None:
	parent = os.path.dirname(path)
	if parent:
		os.makedirs(parent, exist_ok=True)


def write_json(path: str, data: dict) -> None:
	"""原子写入 JSON 文件（先写临时文件再替换）。"""
	ensure_parent_dir(path)
	tmp = path + ".tmp"
	with open(tmp, "w", encoding="utf-8") as f:
		json.dump(data, f, ensure_ascii=False, indent=2)
	os.replace(tmp, path)


def snapshot_state(state: dict) -> dict:
	"""创建状态的深拷贝快照，避免并发写入期间被修改。"""
	return copy.deepcopy(state)


def iter_file_chunks(path: str, chunk_size: int) -> Iterable[bytes]:
	"""按固定分片大小迭代读取二进制文件。"""
	with open(path, "rb") as f:
		while True:
			chunk = f.read(chunk_size)
			if not chunk:
				break
			yield chunk


def compute_file_md5(path: str, chunk_size: int = 4 * 1024 * 1024) -> str:
	"""计算文件的全量 MD5（流式读取）。"""
	hash_md5 = hashlib.md5()
	for chunk in iter_file_chunks(path, chunk_size):
		hash_md5.update(chunk)
	return hash_md5.hexdigest()


def compute_block_md5_list(path: str, chunk_size: int) -> tuple[list[str], int]:
	"""返回每个分片的 MD5 列表与总字节数。"""
	md5s: list[str] = []
	total = 0
	for chunk in iter_file_chunks(path, chunk_size):
		total += len(chunk)
		md5s.append(hashlib.md5(chunk).hexdigest())
	return md5s, total


def normalize_remote_path(app_name: str, remote: str) -> str:
	"""规范化网盘路径：若非绝对路径则补全到 /apps/<app_name>/ 下。"""
	remote = remote.strip()
	if not remote:
		raise ValueError("remote 不能为空")
	if remote.startswith("/"):
		return remote
	# 第三方应用的文件路径通常要求在 /apps/<app-name>/ 下
	return f"/apps/{app_name}/" + remote.lstrip("/")


def is_timeout_error(exc: Exception) -> bool:
	"""判断异常是否为超时类错误。"""
	msg = str(exc).lower()
	if "timeout" in msg or "timed out" in msg:
		return True
	if isinstance(exc, TimeoutError):
		return True
	return False


def summarize_api_result(res: dict) -> str:
	"""生成精简的 API 返回摘要，避免输出完整 payload。"""
	if not isinstance(res, dict):
		return str(res)
	parts: list[str] = []
	errno = res.get("errno")
	errmsg = res.get("errmsg") or res.get("error_msg") or ""
	path = res.get("path") or res.get("server_filename") or res.get("filename") or ""
	fs_id = res.get("fs_id") or res.get("file_id") or ""
	size = res.get("size") or res.get("fs_size") or ""
	if errno is not None:
		parts.append(f"errno={errno}")
	if errmsg:
		parts.append(f"msg={errmsg}")
	if path:
		parts.append(f"path={path}")
	if fs_id:
		parts.append(f"fs_id={fs_id}")
	if size != "":
		parts.append(f"size={size}")
	return ", ".join(parts) if parts else "ok"
