from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from typing import Iterable, Optional, Tuple

DEFAULT_STATE_PATH = "./data/netdisk_backup_state.json"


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


def _ensure_str_path(
	path: str | bytes | bytearray | memoryview | os.PathLike[str] | os.PathLike[bytes],
) -> str:
	path = os.fspath(path)
	if isinstance(path, str):
		return path
	# watchdog may provide bytes/bytearray/memoryview; normalize to bytes then decode
	return bytes(path).decode(encoding=sys.getfilesystemencoding(), errors="surrogateescape")


def _ensure_parent_dir(path: str) -> None:
	parent = os.path.dirname(path)
	if parent:
		os.makedirs(parent, exist_ok=True)


def write_json(path: str, data: dict) -> None:
	"""原子写入 JSON 文件（先写临时文件再替换）。"""
	_ensure_parent_dir(path)
	tmp = path + ".tmp"
	with open(tmp, "w", encoding="utf-8") as f:
		json.dump(data, f, ensure_ascii=False, indent=2)
	os.replace(tmp, path)


def iter_file_chunks(path: str, chunk_size: int) -> Iterable[bytes]:
	"""按固定分片大小迭代读取二进制文件。"""
	with open(path, "rb") as f:
		while True:
			chunk = f.read(chunk_size)
			if not chunk:
				break
			yield chunk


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
