from __future__ import annotations

import openapi_client
from time import sleep
from openapi_client.api import auth_api

from utils import now_ts, read_json, write_json


def _token_is_valid(token: dict) -> bool:
	access_token = (token.get("access_token") or "").strip()
	expires_at = int(token.get("expires_at") or 0)
	# 留 60 秒余量，避免刚拿到 token 就过期
	return bool(access_token) and (now_ts() + 60) < expires_at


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
	data["expires_at"] = now_ts() + max(expires_in, 0)

	write_json(cache_path, data)
	return data


def login_device_code(client_id: str, client_secret: str, token_cache: str, scope: str = "basic,netdisk") -> dict:
	"""设备码登录：适合命令行脚本/服务器，不依赖回调地址。"""
	with openapi_client.ApiClient() as api_client:
		api = auth_api.AuthApi(api_client)
		dc = api.oauth_token_device_code(client_id, scope)

		print("请在浏览器打开并授权：")
		print(f"  verification_url: {dc.verification_url}")
		print(f"  user_code:        {dc.user_code}")
		if getattr(dc, "qrcode_url", None):
			print(f"  qrcode_url:       {dc.qrcode_url}")
		print(f"  本次授权有效期:     {dc.expires_in} 秒")

		interval = max(int(getattr(dc, "interval", 5) or 5), 1)
		deadline = now_ts() + int(getattr(dc, "expires_in", 600) or 600)

		while now_ts() < deadline:
			try:
				tok = api.oauth_token_device_token(dc.device_code, client_id, client_secret)
				saved = _save_token(token_cache, tok)
				print(f"登录成功，token 已写入: {token_cache}")
				return saved
			except openapi_client.ApiException as e:
				body = getattr(e, "body", "") or ""
				# 常见：authorization_pending / slow_down / expired_token / access_denied
				if "authorization_pending" in body:
					sleep(interval)
					continue
				if "slow_down" in body:
					interval += 2
					sleep(interval)
					continue
				raise

	raise SystemExit("登录超时：未在有效期内完成授权")


def refresh_access_token_if_needed(client_id: str, client_secret: str, token_cache: str) -> str:
	token = read_json(token_cache)
	if _token_is_valid(token):
		return token["access_token"]

	refresh_token = (token.get("refresh_token") or "").strip()
	if not refresh_token:
		raise SystemExit(
			f"未找到可用 token（或已过期且无 refresh_token）。请先运行：python main.py login\n"
			f"token 缓存路径：{token_cache}"
		)

	with openapi_client.ApiClient() as api_client:
		api = auth_api.AuthApi(api_client)
		try:
			tok = api.oauth_token_refresh_token(refresh_token, client_id, client_secret)
		except openapi_client.ApiException as e:
			raise SystemExit(
				"refresh_token 刷新失败。通常是 refresh_token 失效/被回收，"
				"请重新运行 login 获取新的授权。\n"
				f"错误详情：{getattr(e, 'body', str(e))}"
			)

	saved = _save_token(token_cache, tok)
	return saved["access_token"]
