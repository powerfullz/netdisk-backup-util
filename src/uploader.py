from __future__ import annotations

import io
import json
import os
import time
import asyncio
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, Optional, Protocol, Tuple

import openapi_client
from openapi_client.api import filemanager_api, fileupload_api

from auth_flow import refresh_access_token_if_needed
from encryption import (
	compute_encrypted_block_md5_list,
	iter_encrypted_chunks,
	prepare_encryption_meta,
	encrypt_path,
	ENCRYPTED_EXT,
)
from utils import compute_block_md5_list, iter_file_chunks, normalize_remote_path, summarize_api_result, is_timeout_error


def _format_bytes(num: float) -> str:
	units = ["B", "KB", "MB", "GB", "TB"]
	idx = 0
	while num >= 1024 and idx < len(units) - 1:
		num /= 1024
		idx += 1
	return f"{num:.2f}{units[idx]}"


class UploadConfig(Protocol):
	@property
	def app_name(self) -> str: ...
	@property
	def client_id(self) -> str: ...
	@property
	def client_secret(self) -> str: ...
	@property
	def token_cache(self) -> str: ...
	@property
	def chunk_size(self) -> int: ...
	@property
	def encrypt(self) -> bool: ...
	@property
	def encrypt_filename(self) -> bool: ...
	@property
	def password(self) -> Optional[str]: ...
	@property
	def request_timeout(self) -> float | tuple[float, float] | None: ...
	@property
	def async_concurrency(self) -> int: ...
	@property
	def retry_times(self) -> int: ...
	@property
	def retry_delay(self) -> float: ...
	@property
	def batch_size(self) -> int: ...


@dataclass(frozen=True)
class UploadTask:
	local_path: str
	remote_base: str
	remote_rel: str
	stable_info: Tuple[int, int]
	encrypt: bool
	encrypt_filename: bool = False
	timestamp: float = 0.0
	event_type: str = "created"

	@property
	def remote_path(self) -> str:
		"""兼容旧代码：返回拼接后的远程路径"""
		if not self.remote_base:
			return self.remote_rel
		return f"{self.remote_base}/{self.remote_rel}"


def upload_file(
	app_name: str,
	access_token: str,
	local_path: str,
	remote_path: str,
	*,
	chunk_size: int = 4 * 1024 * 1024,
	encrypt: bool = False,
	encrypt_filename: bool = False,
	password: str | None = None,
	request_timeout: float | tuple[float, float] | None = None,
	async_concurrency: int = 3,
	remote_base: str = "",
) -> dict:
	return _upload_to_path(
		app_name,
		access_token,
		local_path,
		remote_path,
		chunk_size=chunk_size,
		encrypt=encrypt,
		encrypt_filename=encrypt_filename,
		password=password,
		request_timeout=request_timeout,
		replace_on_conflict=True,
		async_concurrency=async_concurrency,
		remote_base=remote_base,
	)


def upload_with_retry(
	cfg: UploadConfig,
	access_token: str,
	local_path: str,
	remote_path: str,
	*,
	encrypt: bool | None = None,
	encrypt_filename: bool | None = None,
	remote_base: str = "",
) -> dict:
	last_exc: Exception | None = None
	# 优先使用显式指定的加密选项，否则回退到全局配置
	do_encrypt = encrypt if encrypt is not None else cfg.encrypt
	do_encrypt_filename = encrypt_filename if encrypt_filename is not None else cfg.encrypt_filename

	for attempt in range(1, max(cfg.retry_times, 1) + 1):
		try:
			return upload_file(
				cfg.app_name,
				access_token,
				local_path,
				remote_path,
				chunk_size=cfg.chunk_size,
				encrypt=do_encrypt,
				encrypt_filename=do_encrypt_filename,
				password=cfg.password,
				request_timeout=cfg.request_timeout,
				async_concurrency=cfg.async_concurrency,
				remote_base=remote_base,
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


def upload_task_with_retry(cfg: UploadConfig, access_token: str, task: UploadTask) -> dict:
	"""带重试机制的单文件上传"""
	return upload_with_retry(
		cfg,
		access_token,
		task.local_path,
		task.remote_rel,
		encrypt=task.encrypt,
		encrypt_filename=task.encrypt_filename,
		remote_base=task.remote_base,
	)


def run_upload_tasks(
	cfg: UploadConfig,
	access_token: str,
	upload_tasks: Iterable[UploadTask],
	*,
	on_success: Callable[[UploadTask, dict], None] | None = None,
	on_failure: Callable[[UploadTask, Exception], None] | None = None,
) -> None:
	upload_tasks = list(upload_tasks)
	if not upload_tasks:
		return
	with ThreadPoolExecutor(max_workers=min(len(upload_tasks), cfg.async_concurrency)) as executor:
		future_to_task = {
			executor.submit(upload_task_with_retry, cfg, access_token, task): task
			for task in upload_tasks
		}
		for future in as_completed(future_to_task):
			task = future_to_task[future]
			try:
				res = future.result()
				if on_success:
					on_success(task, res)
			except Exception as exc:  # pylint: disable=broad-except
				if on_failure:
					on_failure(task, exc)


def batch_upload_files(
	cfg: UploadConfig,
	file_list,
	*,
	base_remote: str = "",
	on_success: Callable[[UploadTask, dict], None] | None = None,
	on_failure: Callable[[UploadTask, Exception], None] | None = None,
) -> None:
	"""批量上传文件列表"""
	access_token = refresh_access_token_if_needed(
		cfg.client_id,
		cfg.client_secret,
		cfg.token_cache,
	)

	upload_tasks = []
	for local_path, rel_path, stable in file_list:
		task = UploadTask(
			local_path=local_path,
			remote_base=base_remote,
			remote_rel=rel_path,
			stable_info=stable,
			encrypt=cfg.encrypt,
			encrypt_filename=cfg.encrypt_filename,
			timestamp=time.time(),
			event_type="created",
		)
		upload_tasks.append(task)

	run_upload_tasks(
		cfg,
		access_token,
		upload_tasks,
		on_success=on_success,
		on_failure=on_failure,
	)


def _upload_part_sync(
	access_token: str,
	remote_path: str,
	uploadid: str,
	idx: int,
	chunk: bytes,
	filename: str,
	request_timeout: float | tuple[float, float] | None,
) -> None:
	max_retries = 5
	last_exception = None

	for attempt in range(1, max_retries + 1):
		try:
			with openapi_client.ApiClient() as api_client:
				api = fileupload_api.FileuploadApi(api_client)
				bio = io.BytesIO(chunk)
				# SDK 的 ApiClient 会读取 file_instance.name 来生成 multipart 的 filename
				bio.name = filename  # type: ignore[attr-defined]
				api.pcssuperfile2(
					access_token,
					str(idx),
					remote_path,
					uploadid,
					"tmpfile",
					file=bio,
					_request_timeout=request_timeout,
				)
			return
		except Exception as e:
			last_exception = e
			# 检查是否为 500 错误或超时等网络问题
			status = getattr(e, "status", None)
			is_server_error = status is not None and status >= 500
			is_network_error = is_timeout_error(e) or "connection" in str(e).lower()

			if attempt < max_retries and (is_server_error or is_network_error):
				# 退避重试
				wait_time = 2 * attempt
				print(
					f"[{filename}] 分片 {idx} 上传失败 (尝试 {attempt}/{max_retries}): {e}。"
					f"等待 {wait_time}s 后重试...",
					flush=True,
				)
				time.sleep(wait_time)
				continue
			
			# 如果不是可重试错误，或者已达最大重试次数，则抛出
			if attempt == max_retries:
				raise


async def _upload_parts_async(
	access_token: str,
	remote_path: str,
	uploadid: str,
	chunk_iter,
	total_chunks: int,
	size: int,
	filename: str,
	request_timeout: float | tuple[float, float] | None,
	*,
	async_concurrency: int,
	start_ts: float,
	last_print_ts: float,
) -> None:
	uploaded_bytes = 0
	completed_chunks = 0
	last_print_percent = 0.0
	in_flight: set[asyncio.Task[None]] = set()
	max_in_flight = max(async_concurrency, 1)

	async def _consume_done(done: set[asyncio.Task[None]]) -> None:
		nonlocal uploaded_bytes, completed_chunks, last_print_ts, last_print_percent
		for task in done:
			chunk_len = getattr(task, "_chunk_len", 0)
			task.result()
			uploaded_bytes += chunk_len
			completed_chunks += 1
			now = time.time()
			
			percent = 100.0 if size <= 0 else uploaded_bytes / size * 100
			if completed_chunks == total_chunks or (now - last_print_ts >= 20.0) or (percent - last_print_percent >= 10.0):
				elapsed = max(now - start_ts, 0.001)
				speed = uploaded_bytes / elapsed
				print(
					f"[{filename}] 上传中: {completed_chunks}/{total_chunks} "
					f"{_format_bytes(uploaded_bytes)}/{_format_bytes(size)} "
					f"({percent:.1f}%) "
					f"{_format_bytes(speed)}/s",
					flush=True,
				)
				last_print_ts = now
				last_print_percent = percent

	for idx, chunk in enumerate(chunk_iter):
		coro = asyncio.to_thread(
			_upload_part_sync,
			access_token,
			remote_path,
			uploadid,
			idx,
			chunk,
			filename,
			request_timeout,
		)
		task = asyncio.create_task(coro)
		setattr(task, "_chunk_len", len(chunk))
		in_flight.add(task)

		if len(in_flight) >= max_in_flight:
			done, in_flight = await asyncio.wait(
				in_flight,
				return_when=asyncio.FIRST_COMPLETED,
			)
			await _consume_done(done)

	if in_flight:
		done, _ = await asyncio.wait(in_flight)
		await _consume_done(done)


def _upload_to_path(
	app_name: str,
	access_token: str,
	local_path: str,
	remote_path: str,
	*,
	chunk_size: int,
	encrypt: bool,
	encrypt_filename: bool,
	password: str | None,
	request_timeout: float | tuple[float, float] | None,
	replace_on_conflict: bool,
	async_concurrency: int,
	remote_base: str = "",
) -> dict:
	if not os.path.isfile(local_path):
		raise SystemExit(f"本地文件不存在：{local_path}")

	if encrypt_filename and password:
		remote_path = encrypt_path(remote_path, password)

	if remote_base:
		# 如果提供了 remote_base，则将其前置且不加密
		remote_path = f"{remote_base}/{remote_path}"

	remote_path = normalize_remote_path(app_name, remote_path)
	meta = None
	if encrypt:
		if not password:
			raise SystemExit("启用加密上传时必须提供密码")
		if not remote_path.endswith(ENCRYPTED_EXT):
			remote_path += ENCRYPTED_EXT
		meta = prepare_encryption_meta(local_path, chunk_size)

	if encrypt and meta:
		md5_list, size = compute_encrypted_block_md5_list(local_path, password or "", meta)
	else:
		md5_list, size = compute_block_md5_list(local_path, chunk_size)
	block_list_json = json.dumps(md5_list, ensure_ascii=False)

	with openapi_client.ApiClient() as api_client:
		api = fileupload_api.FileuploadApi(api_client)

		pre = api.xpanfileprecreate(
			access_token,
			remote_path,
			0,
			size,
			1,
			block_list_json,
			rtype=3,
			_request_timeout=request_timeout,
		)

		if isinstance(pre, dict) and int(pre.get("errno") or 0) != 0:
			raise SystemExit(f"precreate 失败：{summarize_api_result(pre)}")

		uploadid = (pre.get("uploadid") if isinstance(pre, dict) else None) or ""
		if not uploadid:
			# 某些情况下（例如秒传/已存在）可能直接返回无 uploadid 的结果
			if isinstance(pre, dict):
				print(f"precreate 未返回 uploadid，可能无需上传分片：{summarize_api_result(pre)}")
			else:
				print("precreate 未返回 uploadid，可能无需上传分片")
			return pre if isinstance(pre, dict) else {"precreate": str(pre)}

		# upload parts
		total_chunks = len(md5_list)
		uploaded_bytes = 0
		start_ts = time.time()
		last_print_ts = start_ts
		print(
			f"开始上传：{local_path} -> {remote_path} "
			f"({_format_bytes(size)}, {total_chunks} 分片)"
		)
		if encrypt and meta:
			chunk_iter = iter_encrypted_chunks(local_path, password or "", meta)
		else:
			chunk_iter = iter_file_chunks(local_path, chunk_size)
		if async_concurrency <= 1:
			last_print_percent = 0.0
			for idx, chunk in enumerate(chunk_iter):
				_upload_part_sync(
					access_token,
					remote_path,
					uploadid,
					idx,
					chunk,
					os.path.basename(local_path),
					request_timeout,
				)
				uploaded_bytes += len(chunk)
				now = time.time()
				percent = 100.0 if size <= 0 else uploaded_bytes / size * 100
				if idx == total_chunks - 1 or (now - last_print_ts >= 20.0) or (percent - last_print_percent >= 10.0):
					elapsed = max(now - start_ts, 0.001)
					speed = uploaded_bytes / elapsed
					print(
						f"[{os.path.basename(local_path)}] 上传中: {idx + 1}/{total_chunks} "
						f"{_format_bytes(uploaded_bytes)}/{_format_bytes(size)} "
						f"({percent:.1f}%) "
						f"{_format_bytes(speed)}/s",
						flush=True,
					)
					last_print_ts = now
					last_print_percent = percent
		else:
			asyncio.run(
				_upload_parts_async(
					access_token,
					remote_path,
					uploadid,
					chunk_iter,
					total_chunks,
					size,
					os.path.basename(local_path),
					request_timeout,
					async_concurrency=async_concurrency,
					start_ts=start_ts,
					last_print_ts=last_print_ts,
				)
			)
		print("")
		total_elapsed = max(time.time() - start_ts, 0.001)
		print(
			f"[{os.path.basename(local_path)}] 上传完成：{_format_bytes(size)}，"
			f"耗时 {total_elapsed:.2f}s，"
			f"平均 { _format_bytes(size / total_elapsed) }/s"
		)

		created = api.xpanfilecreate(
			access_token,
			remote_path,
			0,
			size,
			uploadid,
			block_list_json,
			rtype=3,
			_request_timeout=request_timeout,
		)

	if isinstance(created, dict) and int(created.get("errno") or 0) != 0:
		if replace_on_conflict and _is_conflict_error(created):
			return _replace_by_temp_upload(
				app_name,
				access_token,
				local_path,
				remote_path,
				chunk_size=chunk_size,
				encrypt=encrypt,
				encrypt_filename=encrypt_filename,
				password=password,
				request_timeout=request_timeout,
				async_concurrency=async_concurrency,
			)
			raise SystemExit(f"create 失败：{summarize_api_result(created)}")

	return created


def ensure_remote_dir(
	app_name: str,
	access_token: str,
	remote_dir: str,
	*,
	request_timeout: float | tuple[float, float] | None = None,
) -> dict:
	remote_path = normalize_remote_path(app_name, remote_dir)
	block_list_json = json.dumps([], ensure_ascii=False)
	with openapi_client.ApiClient() as api_client:
		api = fileupload_api.FileuploadApi(api_client)
		res = api.xpanfilecreate(
			access_token,
			remote_path,
			1,
			0,
			"",
			block_list_json,
			rtype=3,
			_request_timeout=request_timeout,
		)
	if isinstance(res, dict):
		errno = int(res.get("errno") or 0)
		if errno != 0:
			msg = str(res.get("errmsg") or res.get("error_msg") or "")
			if "exist" in msg.lower():
				return res
			raise SystemExit(f"创建远端目录失败：{res}")
	return res if isinstance(res, dict) else {"result": res}


def _is_conflict_error(res: dict) -> bool:
	msg = str(res.get("errmsg") or res.get("error_msg") or "").lower()
	if any(key in msg for key in ("exist", "duplicate", "dup", "conflict", "already")):
		return True
	try:
		errno = int(res.get("errno") or 0)
		return errno in {31062, 12, 10}
	except Exception:
		return False


def _replace_by_temp_upload(
	app_name: str,
	access_token: str,
	local_path: str,
	remote_path: str,
	*,
	chunk_size: int,
	encrypt: bool,
	encrypt_filename: bool,
	password: str | None,
	request_timeout: float | tuple[float, float] | None,
	async_concurrency: int,
) -> dict:
	dir_path = os.path.dirname(remote_path)
	base_name = os.path.basename(remote_path)
	suffix = int(time.time())
	temp_name = f".uploading.{base_name}.{suffix}"
	temp_path = f"{dir_path}/{temp_name}" if dir_path else temp_name

	created = _upload_to_path(
		app_name,
		access_token,
		local_path,
		temp_path,
		chunk_size=chunk_size,
		encrypt=encrypt,
		encrypt_filename=encrypt_filename,
		password=password,
		request_timeout=request_timeout,
		replace_on_conflict=False,
		async_concurrency=async_concurrency,
	)

	_delete_remote_file(access_token, remote_path, request_timeout=request_timeout)
	_rename_remote_file(access_token, temp_path, base_name, request_timeout=request_timeout)
	return created


def _delete_remote_file(
	access_token: str,
	remote_path: str,
	*,
	request_timeout: float | tuple[float, float] | None,
) -> None:
	with openapi_client.ApiClient() as api_client:
		api = filemanager_api.FilemanagerApi(api_client)
		filelist = json.dumps([remote_path], ensure_ascii=False)
		res = api.filemanagerdelete(
			access_token,
			0,
			filelist,
			_request_timeout=request_timeout,
		)
	if isinstance(res, dict):
		errno = int(res.get("errno") or 0)
		if errno != 0:
			msg = str(res.get("errmsg") or res.get("error_msg") or "").lower()
			if "not exist" in msg or "no such" in msg:
				return
			raise SystemExit(f"删除远端文件失败：{res}")


def _rename_remote_file(
	access_token: str,
	remote_path: str,
	new_name: str,
	*,
	request_timeout: float | tuple[float, float] | None,
) -> None:
	with openapi_client.ApiClient() as api_client:
		api = filemanager_api.FilemanagerApi(api_client)
		filelist = json.dumps([
			{
				"path": remote_path,
				"newname": new_name,
			}
		], ensure_ascii=False)
		res = api.filemanagerrename(
			access_token,
			0,
			filelist,
			_request_timeout=request_timeout,
		)
	if isinstance(res, dict) and int(res.get("errno") or 0) != 0:
		raise SystemExit(f"重命名远端文件失败：{res}")
