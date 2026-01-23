from __future__ import annotations

import io
import json
import os

import openapi_client
from openapi_client.api import fileupload_api

from encryption import (
	compute_encrypted_block_md5_list,
	iter_encrypted_chunks,
	prepare_encryption_meta,
)
from utils import compute_block_md5_list, iter_file_chunks, normalize_remote_path


def upload_file(
	app_name: str,
	access_token: str,
	local_path: str,
	remote_path: str,
	*,
	chunk_size: int = 4 * 1024 * 1024,
	encrypt: bool = False,
	password: str | None = None,
) -> dict:
	if not os.path.isfile(local_path):
		raise SystemExit(f"本地文件不存在：{local_path}")

	remote_path = normalize_remote_path(app_name, remote_path)
	meta = None
	if encrypt:
		if not password:
			raise SystemExit("启用加密上传时必须提供密码")
		if not remote_path.endswith(".encrypted"):
			remote_path += ".encrypted"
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
		)

		if isinstance(pre, dict) and int(pre.get("errno") or 0) != 0:
			raise SystemExit(f"precreate 失败：{pre}")

		uploadid = (pre.get("uploadid") if isinstance(pre, dict) else None) or ""
		if not uploadid:
			# 某些情况下（例如秒传/已存在）可能直接返回无 uploadid 的结果
			print("precreate 未返回 uploadid，可能无需上传分片：")
			print(pre)
			return pre if isinstance(pre, dict) else {"precreate": str(pre)}

		# upload parts
		if encrypt and meta:
			chunk_iter = iter_encrypted_chunks(local_path, password or "", meta)
		else:
			chunk_iter = iter_file_chunks(local_path, chunk_size)
		for idx, chunk in enumerate(chunk_iter):
			bio = io.BytesIO(chunk)
			# SDK 的 ApiClient 会读取 file_instance.name 来生成 multipart 的 filename
			bio.name = os.path.basename(local_path)  # type: ignore[attr-defined]
			api.pcssuperfile2(
				access_token,
				str(idx),
				remote_path,
				uploadid,
				"tmpfile",
				file=bio,
			)

		created = api.xpanfilecreate(
			access_token,
			remote_path,
			0,
			size,
			uploadid,
			block_list_json,
			rtype=3,
		)

		return created
