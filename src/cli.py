"""netdisk-backup-util
- 登录：python main.py login
- 上传：python main.py upload --local demo/uploadtestdata/a.txt --remote a.txt
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from typing import Optional

from auth_flow import login_device_code, refresh_access_token_if_needed
from checker import CheckConfig, check_directories
from encryption import decrypt_file, ENCRYPTED_EXT
from uploader import upload_file
from watcher import WatchConfig, watch_directory, watch_directories
from utils import (
	DEFAULT_FAILED_UPLOADS_PATH,
	iter_failed_upload_items,
	load_env,
	load_json_config,
	record_failed_upload,
	remove_failed_upload,
	summarize_api_result,
)


@dataclass(frozen=True)
class AppConfig:
	client_id: str
	client_secret: str
	app_name: str
	token_cache: str
	encryption_password: Optional[str]

def _try_load_dotenv() -> None:
	"""尝试加载项目根目录的 .env 文件（如果存在且安装了 python-dotenv）。"""
	try:
		from dotenv import load_dotenv  # type: ignore
		load_dotenv()
	except Exception:
		return


def load_config() -> AppConfig:
    # 统一从 .env / 环境变量读取配置
    _try_load_dotenv()

    client_id = load_env("BAIDU_APP_KEY")
    client_secret = load_env("BAIDU_SECRET_KEY")
    app_name = load_env("BAIDU_APP_NAME")
    token_cache = load_env("BAIDU_TOKEN_CACHE") or "./data/.token.json"
    encryption_password = load_env("FILE_ENCRYPTION_PASSWORD") or None

    missing = [
        k
        for k, v in {
            "BAIDU_APP_KEY": client_id,
            "BAIDU_SECRET_KEY": client_secret,
            "BAIDU_APP_NAME": app_name,
        }.items()
        if not v
    ]
    if missing:
        # 关键配置缺失则直接退出，避免后续流程报错
        raise SystemExit(
			"缺少配置：" + ", ".join(missing) + "。\n"
			"请先在项目根目录 `.env` 填好（或设置同名环境变量）。"
		)

    return AppConfig(
		client_id=client_id,
		client_secret=client_secret,
		app_name=app_name,
		token_cache=token_cache,
		encryption_password=encryption_password,
	)


def _require_encryption_password(cfg: AppConfig) -> str:
    password = (cfg.encryption_password or "").strip()
    if not password:
        raise SystemExit(
            f"缺少加密密码，请设置环境变量 FILE_ENCRYPTION_PASSWORD（或写入 .env）。"
        )
    return password


def build_parser() -> argparse.ArgumentParser:
	# 尝试从环境变量读取默认分片大小
	env_chunk_size = load_env("CHUNK_SIZE")
	try:
		default_chunk_size = int(env_chunk_size) if env_chunk_size else 4 * 1024 * 1024
	except ValueError:
		default_chunk_size = 4 * 1024 * 1024

	# 命令行参数定义（多子命令）
	p = argparse.ArgumentParser(description="百度网盘 xpan SDK 登录与上传示例")
	sub = p.add_subparsers(dest="cmd", required=True)

	p_login = sub.add_parser("login", help="使用 device code 登录并缓存 token")
	p_login.add_argument("--scope", default="basic,netdisk", help="OAuth scope（默认 basic,netdisk）")

	p_up = sub.add_parser("upload", help="上传单个文件")
	p_up.add_argument("--local", required=True, help="本地文件路径")
	p_up.add_argument("--remote", required=True, help="网盘路径：绝对路径或相对 app 根路径")
	p_up.add_argument("--chunk-size", type=int, default=default_chunk_size, help=f"分片大小（默认 {default_chunk_size/1024/1024:.1f}MB）")
	p_up.add_argument("--encrypt", action="store_true", help="启用 AES-128 加密并自动追加 .encrypted")
	p_up.add_argument("--encrypt-filename", action="store_true", help="启用文件名及路径加密")
	p_up.add_argument("--concurrency", type=int, default=3, help="分片并发上传数（默认 3）")

	p_dec = sub.add_parser("decrypt", help="解密 .encrypted 文件或目录（支持递归与多输入）")
	p_dec.add_argument("--input", required=True, nargs="+", help="输入 .encrypted 文件或目录路径（可多个）")
	p_dec.add_argument("--output", help="输出文件路径（仅在单文件输入时生效）")
	p_dec.add_argument("--delete-source", action="store_true", help="解密成功后删除原 .encrypted 文件")

	p_watch = sub.add_parser("watch", help="监控目录变化并自动上传")
	p_watch.add_argument("--dir", help="监听目录（单目录模式）")
	p_watch.add_argument("--config", help="监听配置文件（JSON），包含本地目录与远端相对路径映射（默认 ./backup_plan.json）")
	p_watch.add_argument("--chunk-size", type=int, default=default_chunk_size, help=f"分片大小（默认 {default_chunk_size/1024/1024:.1f}MB）")
	p_watch.add_argument("--encrypt", action="store_true", help="启用 AES-128 加密并自动追加 .encrypted")
	p_watch.add_argument("--encrypt-filename", action="store_true", help="启用文件名及路径加密")
	p_watch.add_argument("--concurrency", type=int, default=3, help="分片并发上传数（默认 3）")

	p_retry = sub.add_parser("retry-failed", help="重新上传失败的项目（从 JSON 记录中读取）")
	p_retry.add_argument("--file", default=DEFAULT_FAILED_UPLOADS_PATH, help="失败记录 JSON 路径（默认 ./data/failed_uploads.json）")
	p_retry.add_argument("--limit", type=int, default=0, help="限制重试条目数量（默认 0 表示不限）")
	p_retry.add_argument("--chunk-size", type=int, default=default_chunk_size, help=f"分片大小（默认 {default_chunk_size/1024/1024:.1f}MB）")
	p_retry.add_argument("--concurrency", type=int, default=3, help="分片并发上传数（默认 3）")

	p_check = sub.add_parser("check", help="校验本地与远端一致性（仅对账，不上传）")
	p_check.add_argument("--dir", help="本地目录（单目录模式）")
	p_check.add_argument("--remote", help="远端相对路径（配合 --dir 使用）")
	p_check.add_argument("--config", help="监听配置文件（JSON），默认 ./backup_plan.json")
	p_check.add_argument("--checksum", action="store_true", help="启用 checksum 对账（优先使用远端 md5）")
	p_check.add_argument("--encrypt", action="store_true", help="按加密上传的文件名规则校验（会匹配 .encrypted）")
	p_check.add_argument("--encrypt-filename", action="store_true", help="按文件名加密规则校验")
	p_check.add_argument("--chunk-size", type=int, default=default_chunk_size, help=f"分片大小（默认 {default_chunk_size/1024/1024:.1f}MB）")

	return p


def _default_decrypt_output(input_path: str, password: str | None = None) -> str:
	"""默认解密输出规则：处理后缀并尝试解密文件名。"""
	dirname = os.path.dirname(input_path)
	basename = os.path.basename(input_path)

	from encryption import FILENAME_ENCRYPT_PREFIX, decrypt_name

	# 如果有密码，尝试调用 decrypt_name（它会自动处理 .encrypted 后缀和 NDB64_ 前缀）
	if password:
		decrypted = decrypt_name(basename, password)
		if decrypted != basename:
			return os.path.join(dirname, decrypted)

	# 如果没有解密成功，或者是没有密码的情况，则回退到简单的后缀移除逻辑
	has_ext = basename.endswith(ENCRYPTED_EXT)
	if has_ext:
		basename = basename[: -len(ENCRYPTED_EXT)]
	else:
		# 既没有后缀也不是加密文件名，追加 .decrypted
		basename += ".decrypted"

	return os.path.join(dirname, basename)


def _iter_decrypt_files(inputs: list[str]) -> list[str]:
	# 支持多个输入与目录递归，自动收集 .encrypted 文件
	files: list[str] = []
	seen: set[str] = set()
	for raw_path in inputs:
		path = os.path.abspath(raw_path)
		if os.path.isdir(path):
			# 目录递归：仅处理 .encrypted 文件
			for root, _, filenames in os.walk(path):
				for name in filenames:
					if not name.endswith(ENCRYPTED_EXT):
						continue
					full_path = os.path.join(root, name)
					if full_path not in seen:
						seen.add(full_path)
						files.append(full_path)
		elif os.path.isfile(path):
			if path not in seen:
				seen.add(path)
				files.append(path)
		else:
			raise SystemExit(f"输入路径不存在：{raw_path}")
	return files


def _load_watch_mappings(path: str) -> list[tuple[str, str, tuple[str, ...], bool, bool]]:
	data = load_json_config(path)
	if not data:
		raise SystemExit(f"配置文件为空或不存在：{path}")

	raw = data.get("watch") if isinstance(data, dict) else data
	if isinstance(raw, dict):
		raw = [raw]
	if not isinstance(raw, list):
		raise SystemExit("配置格式错误：watch 必须是列表")

	mappings: list[tuple[str, str, tuple[str, ...], bool, bool]] = []
	for idx, item in enumerate(raw, start=1):
		if not isinstance(item, dict):
			raise SystemExit(f"配置项格式错误：第 {idx} 项不是对象")
		local = (item.get("local") or item.get("dir") or "").strip()
		remote = (item.get("remote") or item.get("remote_base") or "").strip()
		excludes = item.get("exclude") or item.get("excludes") or []
		encrypt = bool(item.get("encrypt", False))
		encrypt_filename = bool(item.get("encrypt_filename", False))
		if isinstance(excludes, str):
			excludes = [excludes]
		if not isinstance(excludes, list):
			raise SystemExit(f"配置项 exclude 必须是字符串或字符串列表：第 {idx} 项")
		exclude_list = tuple(str(x).strip() for x in excludes if str(x).strip())
		if not local:
			raise SystemExit(f"配置项缺少 local/dir：第 {idx} 项")
		mappings.append((local, remote, exclude_list, encrypt, encrypt_filename))

	return mappings


def main(argv: Optional[list[str]] = None) -> int:
	args = build_parser().parse_args(argv)

	# 检查 chunk_size 是否符合百度网盘建议（4MB），给出警告
	if hasattr(args, "chunk_size") and args.chunk_size and args.chunk_size > 4 * 1024 * 1024:
		print(
			f"WARNING: 当前分片大小 ({args.chunk_size} 字节) 大于 4MB。\n"
			f"百度网盘 API 建议分片大小不超过 4MB，过大分片极易导致 500 Internal Server Error 或 API 报错 (31364/31299)。\n"
			f"建议设置 CHUNK_SIZE=4194304 或移除自定义配置以使用默认值。",
			file=sys.stderr
		)

	cfg = load_config()

	if args.cmd == "login":
		# 设备码登录并缓存 token
		login_device_code(cfg.client_id, cfg.client_secret, cfg.token_cache, scope=args.scope)
		return 0

	if args.cmd == "upload":
		# 上传单文件（可选加密）
		access_token = refresh_access_token_if_needed(cfg.client_id, cfg.client_secret, cfg.token_cache)
		password = cfg.encryption_password
		if args.encrypt:
			password = _require_encryption_password(cfg)
		
		# 将远程路径拆分为目录部分和文件部分，目录部分作为 base 不加密
		remote_parts = args.remote.replace("\\", "/").rstrip("/").split("/")
		if len(remote_parts) > 1:
			remote_base = "/".join(remote_parts[:-1])
			remote_rel = remote_parts[-1]
		else:
			remote_base = ""
			remote_rel = args.remote

		try:
			res = upload_file(
				cfg.app_name,
				access_token,
				args.local,
				remote_rel,
				chunk_size=args.chunk_size,
				encrypt=args.encrypt,
				encrypt_filename=args.encrypt_filename,
				password=password,
				async_concurrency=args.concurrency,
				remote_base=remote_base,
			)
			print("上传结果：")
			print(summarize_api_result(res) if isinstance(res, dict) else res)
			return 0
		except Exception as exc:
			try:
				st = os.stat(args.local)
				mtime_ns, size = int(st.st_mtime_ns), int(st.st_size)
			except Exception:
				mtime_ns, size = 0, 0
			record_failed_upload(
				DEFAULT_FAILED_UPLOADS_PATH,
				local_path=os.path.abspath(args.local),
				remote_path=args.remote,
				rel_path=os.path.basename(args.local),
				encrypt=bool(args.encrypt),
				encrypt_filename=bool(args.encrypt_filename),
				mtime_ns=mtime_ns,
				size=size,
				error=str(exc),
			)
			raise

	if args.cmd == "decrypt":
		# 解密文件/目录（支持多输入），可选删除源文件
		password = _require_encryption_password(cfg)
		input_files = _iter_decrypt_files(args.input)
		if not input_files:
			raise SystemExit("未找到可解密的 .encrypted 文件")
		if args.output and len(input_files) != 1:
			raise SystemExit("--output 仅在单文件输入时生效")
		for input_path in input_files:
			output_path = args.output or _default_decrypt_output(input_path, password)
			decrypt_file(input_path, output_path, password)
			if args.delete_source:
				os.remove(input_path)
			print(f"解密完成：{output_path}")
		return 0

	if args.cmd == "watch":
		# 监听目录变化并自动上传
		password = cfg.encryption_password
		if args.encrypt:
			password = _require_encryption_password(cfg)
		default_config = os.path.abspath("./backup_plan.json")
		config_path = args.config or (default_config if os.path.exists(default_config) else "")
		if config_path:
			mappings = _load_watch_mappings(config_path)
			if not mappings:
				raise SystemExit("配置文件中未找到可监听的目录映射")
			primary_watch_dir = mappings[0][0]
			watch_mappings = mappings
			watch_directories(
				WatchConfig(
					app_name=cfg.app_name,
					client_id=cfg.client_id,
					client_secret=cfg.client_secret,
					token_cache=cfg.token_cache,
					watch_dir=primary_watch_dir,
					chunk_size=args.chunk_size,
					encrypt=args.encrypt,
					encrypt_filename=args.encrypt_filename,
					password=password,
					async_concurrency=args.concurrency,
				),
				watch_mappings,
			)
		else:
			watch_dir = args.dir or ""
			if not watch_dir:
				raise SystemExit("未设置监听目录：请通过 --dir 指定，或在 ./backup_plan.json 中配置并使用默认读取")
			watch_directory(
				WatchConfig(
					app_name=cfg.app_name,
					client_id=cfg.client_id,
					client_secret=cfg.client_secret,
					token_cache=cfg.token_cache,
					watch_dir=watch_dir,
					chunk_size=args.chunk_size,
					encrypt=args.encrypt,
					encrypt_filename=args.encrypt_filename,
					password=password,
					async_concurrency=args.concurrency,
				)
			)
		return 0

	if args.cmd == "retry-failed":
		failed_path = os.path.abspath(args.file)
		items = iter_failed_upload_items(failed_path)
		if not items:
			print("没有需要重试的失败项。")
			return 0
		limit = max(int(args.limit or 0), 0)
		if limit:
			items = items[:limit]
		access_token = refresh_access_token_if_needed(cfg.client_id, cfg.client_secret, cfg.token_cache)
		password = cfg.encryption_password or ""
		success_count = 0
		for item in items:
			local_path = str(item.get("local_path") or "")
			remote_path = str(item.get("remote_path") or "")
			if not local_path or not remote_path:
				continue
			if not os.path.isfile(local_path):
				record_failed_upload(
					failed_path,
					local_path=local_path,
					remote_path=remote_path,
					rel_path=str(item.get("rel_path") or os.path.basename(local_path)),
					encrypt=bool(item.get("encrypt")),
					encrypt_filename=bool(item.get("encrypt_filename")),
					mtime_ns=int(item.get("mtime_ns") or 0),
					size=int(item.get("size") or 0),
					error="本地文件不存在，跳过重试",
				)
				print(f"跳过（本地文件不存在）：{local_path}")
				continue
			need_encrypt = bool(item.get("encrypt"))
			need_encrypt_filename = bool(item.get("encrypt_filename"))
			if need_encrypt and not password.strip():
				record_failed_upload(
					failed_path,
					local_path=local_path,
					remote_path=remote_path,
					rel_path=str(item.get("rel_path") or os.path.basename(local_path)),
					encrypt=True,
					encrypt_filename=need_encrypt_filename,
					mtime_ns=int(item.get("mtime_ns") or 0),
					size=int(item.get("size") or 0),
					error="缺少加密密码，无法重试",
				)
				print(f"跳过（缺少加密密码）：{local_path}")
				continue
			try:
				res = upload_file(
					cfg.app_name,
					access_token,
					local_path,
					remote_path,
					chunk_size=args.chunk_size,
					encrypt=need_encrypt,
					encrypt_filename=need_encrypt_filename,
					password=password if need_encrypt else None,
					async_concurrency=args.concurrency,
				)
				remove_failed_upload(failed_path, local_path, remote_path)
				success_count += 1
				print(f"重试成功：{local_path} -> {remote_path}")
				if isinstance(res, dict) and res:
					print(f"上传结果：{summarize_api_result(res)}")
			except Exception as exc:
				try:
					st = os.stat(local_path)
					mtime_ns, size = int(st.st_mtime_ns), int(st.st_size)
				except Exception:
					mtime_ns, size = int(item.get("mtime_ns") or 0), int(item.get("size") or 0)
				record_failed_upload(
					failed_path,
					local_path=local_path,
					remote_path=remote_path,
					rel_path=str(item.get("rel_path") or os.path.basename(local_path)),
					encrypt=need_encrypt,
					encrypt_filename=need_encrypt_filename,
					mtime_ns=mtime_ns,
					size=size,
					error=str(exc),
				)
				print(f"重试失败：{local_path} ({exc})")
		print(f"重试完成，成功 {success_count} 个，剩余失败 {len(iter_failed_upload_items(failed_path))} 个")
		return 0

	if args.cmd == "check":
		password = cfg.encryption_password
		if args.encrypt:
			password = _require_encryption_password(cfg)
		default_config = os.path.abspath("./backup_plan.json")
		config_path = args.config or (default_config if os.path.exists(default_config) else "")
		if config_path:
			mappings = _load_watch_mappings(config_path)
			if not mappings:
				raise SystemExit("配置文件中未找到可校验的目录映射")
		else:
			watch_dir = args.dir or ""
			if not watch_dir:
				raise SystemExit("未设置校验目录：请通过 --dir 指定，或在 ./backup_plan.json 中配置并使用默认读取")
			remote = (args.remote or "").strip()
			mappings = [(watch_dir, remote, tuple(), args.encrypt, args.encrypt_filename)]

		return check_directories(
			CheckConfig(
				app_name=cfg.app_name,
				client_id=cfg.client_id,
				client_secret=cfg.client_secret,
				token_cache=cfg.token_cache,
				chunk_size=args.chunk_size,
				encrypt=args.encrypt,
				encrypt_filename=args.encrypt_filename,
				password=password,
				checksum=args.checksum,
			),
			mappings,
		)

	raise SystemExit("未知命令")


if __name__ == "__main__":
	raise SystemExit(main())
