"""netdisk-backup-util 示例入口

本项目的 `openapi_client/` 是通过 OpenAPI Generator 生成的百度网盘（xpan）SDK。

这个脚本演示两件事：
1) 使用设备码（Device Code）方式登录并获取 access_token/refresh_token
2) 使用 access_token 上传一个本地文件到百度网盘（precreate -> upload -> create）

使用前请先在根目录 `.env` 填好：
- BAIDU_CLIENT_ID
- BAIDU_CLIENT_SECRET
- BAIDU_APP_NAME（上传到 /apps/<APP_NAME>/...）

然后：
- 登录：python main.py login
- 上传：python main.py upload --local demo/uploadtestdata/a.txt --remote a.txt
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import time
from dataclasses import dataclass
from typing import Iterable, Optional

import openapi_client
from openapi_client.api import auth_api, fileupload_api


def _try_load_dotenv() -> None:
	"""可选加载 .env（推荐）；若未安装 python-dotenv 则忽略。"""
	try:
		from dotenv import load_dotenv  # type: ignore

		load_dotenv()
	except Exception:
		return


def _now_ts() -> int:
	return int(time.time())


def _read_json(path: str) -> dict:
	try:
		with open(path, "r", encoding="utf-8") as f:
			data = json.load(f)
		return data if isinstance(data, dict) else {}
	except FileNotFoundError:
		return {}
	except Exception:
		return {}


def _write_json(path: str, data: dict) -> None:
	tmp = path + ".tmp"
	with open(tmp, "w", encoding="utf-8") as f:
		json.dump(data, f, ensure_ascii=False, indent=2)
	os.replace(tmp, path)


@dataclass(frozen=True)
class AppConfig:
	client_id: str
	client_secret: str
	app_name: str
	token_cache: str


def load_config() -> AppConfig:
	_try_load_dotenv()

	client_id = (os.getenv("BAIDU_CLIENT_ID") or "").strip()
	client_secret = (os.getenv("BAIDU_CLIENT_SECRET") or "").strip()
	app_name = (os.getenv("BAIDU_APP_NAME") or "").strip()
	token_cache = (os.getenv("BAIDU_TOKEN_CACHE") or ".token.json").strip()

	missing = [k for k, v in {
		"BAIDU_CLIENT_ID": client_id,
		"BAIDU_CLIENT_SECRET": client_secret,
		"BAIDU_APP_NAME": app_name,
	}.items() if not v]
	if missing:
		raise SystemExit(
			"缺少配置：" + ", ".join(missing) + "。\n"
			"请先在项目根目录 `.env` 填好（或设置同名环境变量）。"
		)

	return AppConfig(
		client_id=client_id,
		client_secret=client_secret,
		app_name=app_name,
		token_cache=token_cache,
	)


def _token_is_valid(token: dict) -> bool:
	access_token = (token.get("access_token") or "").strip()
	expires_at = int(token.get("expires_at") or 0)
	# 留 60 秒余量，避免刚拿到 token 就过期
	return bool(access_token) and (_now_ts() + 60) < expires_at


def _save_token(cache_path: str, token_resp) -> dict:
	data = {
		"access_token": getattr(token_resp, "access_token", None),
		"refresh_token": getattr(token_resp, "refresh_token", None),
		"expires_in": getattr(token_resp, "expires_in", None),
		"scope": getattr(token_resp, "scope", None),
	}
	try:
		expires_in = int(data.get("expires_in") or 0)
	except Exception:
		expires_in = 0
	data["expires_at"] = _now_ts() + max(expires_in, 0)

	_write_json(cache_path, data)
	return data


def login_device_code(cfg: AppConfig, scope: str = "basic,netdisk") -> dict:
	"""设备码登录：适合命令行脚本/服务器，不依赖回调地址。"""
	with openapi_client.ApiClient() as api_client:
		api = auth_api.AuthApi(api_client)
		dc = api.oauth_token_device_code(cfg.client_id, scope)

		print("请在浏览器打开并授权：")
		print(f"  verification_url: {dc.verification_url}")
		print(f"  user_code:        {dc.user_code}")
		if getattr(dc, "qrcode_url", None):
			print(f"  qrcode_url:       {dc.qrcode_url}")
		print(f"  本次授权有效期:     {dc.expires_in} 秒")

		interval = max(int(getattr(dc, "interval", 5) or 5), 1)
		deadline = _now_ts() + int(getattr(dc, "expires_in", 600) or 600)

		while _now_ts() < deadline:
			try:
				tok = api.oauth_token_device_token(dc.device_code, cfg.client_id, cfg.client_secret)
				saved = _save_token(cfg.token_cache, tok)
				print(f"登录成功，token 已写入: {cfg.token_cache}")
				return saved
			except openapi_client.ApiException as e:
				body = getattr(e, "body", "") or ""
				# 常见：authorization_pending / slow_down / expired_token / access_denied
				if "authorization_pending" in body:
					time.sleep(interval)
					continue
				if "slow_down" in body:
					interval += 2
					time.sleep(interval)
					continue
				raise

	raise SystemExit("登录超时：未在有效期内完成授权")


def refresh_access_token_if_needed(cfg: AppConfig) -> str:
	token = _read_json(cfg.token_cache)
	if _token_is_valid(token):
		return token["access_token"]

	refresh_token = (token.get("refresh_token") or "").strip()
	if not refresh_token:
		raise SystemExit(
			f"未找到可用 token（或已过期且无 refresh_token）。请先运行：python main.py login\n"
			f"token 缓存路径：{cfg.token_cache}"
		)

	with openapi_client.ApiClient() as api_client:
		api = auth_api.AuthApi(api_client)
		try:
			tok = api.oauth_token_refresh_token(refresh_token, cfg.client_id, cfg.client_secret)
		except openapi_client.ApiException as e:
			raise SystemExit(
				"refresh_token 刷新失败。通常是 refresh_token 失效/被回收，"
				"请重新运行 login 获取新的授权。\n"
				f"错误详情：{getattr(e, 'body', str(e))}"
			)

	saved = _save_token(cfg.token_cache, tok)
	return saved["access_token"]


def iter_file_chunks(path: str, chunk_size: int) -> Iterable[bytes]:
	with open(path, "rb") as f:
		while True:
			chunk = f.read(chunk_size)
			if not chunk:
				break
			yield chunk


def compute_block_md5_list(path: str, chunk_size: int) -> tuple[list[str], int]:
	md5s: list[str] = []
	total = 0
	for chunk in iter_file_chunks(path, chunk_size):
		total += len(chunk)
		md5s.append(hashlib.md5(chunk).hexdigest())
	return md5s, total


def normalize_remote_path(app_name: str, remote: str) -> str:
	remote = remote.strip()
	if not remote:
		raise ValueError("remote 不能为空")
	if remote.startswith("/"):
		return remote
	# 第三方应用的文件路径通常要求在 /apps/<app-name>/ 下
	return f"/apps/{app_name}/" + remote.lstrip("/")


def upload_file(cfg: AppConfig, access_token: str, local_path: str, remote_path: str, *, chunk_size: int = 4 * 1024 * 1024) -> dict:
	if not os.path.isfile(local_path):
		raise SystemExit(f"本地文件不存在：{local_path}")

	remote_path = normalize_remote_path(cfg.app_name, remote_path)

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
		for idx, chunk in enumerate(iter_file_chunks(local_path, chunk_size)):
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


def build_parser() -> argparse.ArgumentParser:
	p = argparse.ArgumentParser(description="百度网盘 xpan SDK 登录与上传示例")
	sub = p.add_subparsers(dest="cmd", required=True)

	p_login = sub.add_parser("login", help="使用 device code 登录并缓存 token")
	p_login.add_argument("--scope", default="basic,netdisk", help="OAuth scope（默认 basic,netdisk）")

	p_up = sub.add_parser("upload", help="上传单个文件")
	p_up.add_argument("--local", required=True, help="本地文件路径")
	p_up.add_argument("--remote", required=True, help="网盘路径：绝对路径或相对 app 根路径")
	p_up.add_argument("--chunk-size", type=int, default=4 * 1024 * 1024, help="分片大小（默认 4MB）")

	return p


def main(argv: Optional[list[str]] = None) -> int:
	args = build_parser().parse_args(argv)
	cfg = load_config()

	if args.cmd == "login":
		login_device_code(cfg, scope=args.scope)
		return 0

	if args.cmd == "upload":
		access_token = refresh_access_token_if_needed(cfg)
		res = upload_file(cfg, access_token, args.local, args.remote, chunk_size=args.chunk_size)
		print("上传结果：")
		print(json.dumps(res, ensure_ascii=False, indent=2) if isinstance(res, dict) else res)
		return 0

	raise SystemExit("未知命令")


if __name__ == "__main__":
	raise SystemExit(main())

