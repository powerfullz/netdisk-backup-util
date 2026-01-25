from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Iterable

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


def _try_load_dotenv() -> None:
	"""可选加载 .env（推荐）；若未安装 python-dotenv 则忽略。"""
	try:
		from dotenv import load_dotenv  # type: ignore

		load_dotenv()
	except Exception:
		return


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
