from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

import openapi_client
from openapi_client.api import fileinfo_api

from auth_flow import refresh_access_token_if_needed
from encryption import (
	iter_encrypted_chunks,
	prepare_encryption_meta,
	decrypt_path,
	encrypt_path,
	ENCRYPTED_EXT,
)
from utils import (
	compute_file_md5,
	iter_files_fast,
	normalize_excludes,
	normalize_remote_path,
)


@dataclass(frozen=True)
class CheckConfig:
	app_name: str
	client_id: str
	client_secret: str
	token_cache: str
	chunk_size: int = 4 * 1024 * 1024
	encrypt: bool = False
	encrypt_filename: bool = False
	password: Optional[str] = None
	checksum: bool = False
	mtime_window_sec: int = 2
	request_timeout: float | tuple[float, float] | None = None


def _remote_rel(base_remote: str, full_path: str) -> Optional[str]:
	base = base_remote.rstrip("/")
	if not full_path.startswith(base):
		return None
	rel = full_path[len(base):].lstrip("/")
	return rel or None


def _collect_remote_listing(
	access_token: str,
	base_remote: str,
	*,
	password: str | None = None,
	encrypt_filename: bool = False,
	request_timeout: float | tuple[float, float] | None,
) -> Dict[str, dict]:
	remote_index: Dict[str, dict] = {}
	queue: list[str] = [base_remote]
	with openapi_client.ApiClient() as api_client:
		api = fileinfo_api.FileinfoApi(api_client)
		while queue:
			current_dir = queue.pop()
			start = 0
			limit = 1000
			while True:
				res = api.xpanfilelist(
					access_token,
					dir=current_dir,
					folder="1",
					start=str(start),
					limit=limit,
					order="time",
					desc=1,
					web="1",
					showempty=1,
					_request_timeout=request_timeout,
				)
				items = []
				if isinstance(res, dict):
					items = res.get("list") or res.get("data") or []
				if not isinstance(items, list):
					items = []
				for item in items:
					if not isinstance(item, dict):
						continue
					path = str(item.get("path") or "")
					if not path:
						continue
					isdir = int(item.get("isdir") or 0)
					if isdir == 1:
						queue.append(path)
						continue
					rel = _remote_rel(base_remote, path)
					if not rel:
						continue

					# 如果启用了文件名加密，则解密相对路径以匹配本地文件
					if encrypt_filename and password:
						rel = decrypt_path(rel, password)

					remote_index[rel] = item
				if len(items) < limit:
					break
				start += limit
	return remote_index


def _compute_encrypted_md5_and_size(path: str, password: str, chunk_size: int) -> Tuple[str, int]:
	meta = prepare_encryption_meta(path, chunk_size)
	hash_md5 = hashlib.md5()
	total = 0
	for chunk in iter_encrypted_chunks(path, password, meta):
		hash_md5.update(chunk)
		total += len(chunk)
	return hash_md5.hexdigest(), total


def check_directories(cfg: CheckConfig, mappings: list[tuple[str, str, Tuple[str, ...], bool, bool]]) -> int:
	if not mappings:
		raise SystemExit("未提供任何需要校验的目录")

	access_token = refresh_access_token_if_needed(
		cfg.client_id,
		cfg.client_secret,
		cfg.token_cache,
	)

	total_missing = 0
	total_mismatch = 0
	total_checked = 0
	total_extra = 0

	for watch_dir, base_remote, excludes, m_encrypt, m_encrypt_fn in mappings:
		abs_dir = os.path.abspath(watch_dir)
		if not os.path.isdir(abs_dir):
			raise SystemExit(f"本地目录不存在或不是目录：{abs_dir}")

		# 映射级别的加密设置 override
		do_encrypt = m_encrypt or cfg.encrypt
		do_encrypt_fn = m_encrypt_fn or cfg.encrypt_filename

		remote_base = base_remote or os.path.basename(os.path.normpath(abs_dir))
		if do_encrypt_fn and cfg.password:
			remote_base = encrypt_path(remote_base, cfg.password)

		remote_root = normalize_remote_path(cfg.app_name, remote_base)
		normalized_excludes = normalize_excludes(abs_dir, list(excludes))

		print(f"开始校验: {abs_dir} -> {remote_root}")
		remote_index = _collect_remote_listing(
			access_token,
			remote_root,
			password=cfg.password,
			encrypt_filename=do_encrypt_fn,
			request_timeout=cfg.request_timeout,
		)
		matched_remote_keys: set[str] = set()

		for local_path, rel_path in iter_files_fast(abs_dir, normalized_excludes):
			# 如果启用了文件名加密，由于 decrypt_path 会去除 .encrypted 后缀，
			# 此时 remote_index 的 key 就是原始相对路径。
			if do_encrypt and not do_encrypt_fn:
				local_key = f"{rel_path}{ENCRYPTED_EXT}"
			else:
				local_key = rel_path

			remote_info = remote_index.get(local_key)
			if not remote_info:
				print(f"缺少远端文件: {rel_path}")
				total_missing += 1
				continue
			matched_remote_keys.add(local_key)
			total_checked += 1

			local_stat = os.stat(local_path)
			local_size = int(local_stat.st_size)
			local_mtime = int(local_stat.st_mtime)
			remote_size = int(remote_info.get("size") or 0)
			remote_mtime = int(remote_info.get("server_mtime") or 0)
			remote_md5 = str(remote_info.get("md5") or "").lower()

			if do_encrypt and not cfg.checksum:
				continue

			if cfg.checksum and remote_md5:
				if do_encrypt:
					if not cfg.password:
						raise SystemExit("启用加密校验需要提供密码")
					local_md5, enc_size = _compute_encrypted_md5_and_size(
						local_path,
						cfg.password,
						cfg.chunk_size,
					)
					if enc_size != remote_size:
						print(f"大小不一致: {rel_path} (local_encrypted={enc_size}, remote={remote_size})")
						total_mismatch += 1
						continue
					if local_md5 != remote_md5:
						print(f"校验失败: {rel_path} (md5 mismatch)")
						total_mismatch += 1
						continue
					continue

				local_md5 = compute_file_md5(local_path, cfg.chunk_size)
				if local_md5 != remote_md5:
					print(f"校验失败: {rel_path} (md5 mismatch)")
					total_mismatch += 1
					continue
				continue

			if remote_size != local_size:
				print(f"大小不一致: {rel_path} (local={local_size}, remote={remote_size})")
				total_mismatch += 1
				continue
			if remote_mtime:
				if abs(remote_mtime - local_mtime) > cfg.mtime_window_sec:
					print(
						f"修改时间差异: {rel_path} "
						f"(local={local_mtime}, remote={remote_mtime})"
					)
					total_mismatch += 1
					continue

		# 统计远端多余文件
		extra = [k for k in remote_index.keys() if k not in matched_remote_keys]
		if extra:
			for rel in extra:
				print(f"远端多余文件: {rel}")
			total_extra += len(extra)

	print(
		"校验完成："
		f"已检查 {total_checked}，"
		f"缺少远端 {total_missing}，"
		f"不一致 {total_mismatch}，"
		f"远端多余 {total_extra}"
	)

	if total_missing or total_mismatch:
		return 2
	return 0
