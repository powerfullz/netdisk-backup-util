from __future__ import annotations

import base64
import hashlib
import os
import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterable, Optional
from Crypto.Cipher import AES


# 加密文件头部格式常量：magic + version + salt + nonce + chunk_size + original_size
ENCRYPTED_MAGIC = b"NDBKUP01"
ENCRYPTED_VERSION = 1

# 密码学参数
SALT_LEN = 16  # PBKDF2 盐长度（字节）
NONCE_LEN = 8  # AES-CTR nonce 长度（字节），与 pycryptodome 的 CTR 计数器拼接
PBKDF2_ITERATIONS = 200_000  # PBKDF2 迭代次数
AES128_KEY_LEN = 16  # AES-128 密钥长度（字节）

# 文件名加密常量
FILENAME_ENCRYPT_PREFIX = "NDB64_"
FILENAME_SALT = b"ND_FILENAME_SALT"  # 固定盐实现确定性加密
ENCRYPTED_EXT = ".encrypted"


@dataclass(frozen=True)
class EncryptionMeta:
	salt: bytes
	nonce: bytes
	chunk_size: int
	original_size: int
	header: bytes
def _derive_aes128_key(password: str, salt: bytes) -> bytes:
	"""使用 PBKDF2-HMAC-SHA256 从口令派生 128-bit 密钥。

	- salt 用于抵抗彩虹表攻击
	- 迭代次数增加口令破解成本
	"""
	return hashlib.pbkdf2_hmac(
		"sha256",
		password.encode("utf-8"),
		salt,
		PBKDF2_ITERATIONS,
		dklen=AES128_KEY_LEN,
	)


def _build_encryption_header(salt: bytes, nonce: bytes, chunk_size: int, original_size: int) -> bytes:
	"""构造加密文件头部（明文存储）。

	头部包含：
	- magic/version：识别格式与版本
	- salt/nonce：解密所需参数
	- chunk_size：用于与上传分片对齐
	- original_size：解密后原始文件长度
	"""
	return b"".join([
		ENCRYPTED_MAGIC,
		bytes([ENCRYPTED_VERSION]),
		salt,
		nonce,
		struct.pack("<I", chunk_size),
		struct.pack("<Q", original_size),
	])


def prepare_encryption_meta(path: str, chunk_size: int, *, salt: bytes | None = None, nonce: bytes | None = None) -> EncryptionMeta:
	if chunk_size <= 0:
		raise ValueError("chunk_size 必须大于 0")
	file_size = os.path.getsize(path)
	use_salt = salt or os.urandom(SALT_LEN)
	use_nonce = nonce or os.urandom(NONCE_LEN)
	if len(use_salt) != SALT_LEN:
		raise ValueError("salt 长度不正确")
	if len(use_nonce) != NONCE_LEN:
		raise ValueError("nonce 长度不正确")
	header = _build_encryption_header(use_salt, use_nonce, chunk_size, file_size)
	return EncryptionMeta(
		salt=use_salt,
		nonce=use_nonce,
		chunk_size=chunk_size,
		original_size=file_size,
		header=header,
	)


def iter_encrypted_chunks(path: str, password: str, meta: EncryptionMeta) -> Iterable[bytes]:
	"""按分片大小迭代加密后的数据（含明文头部）。

	- 采用 AES-CTR：适合流式/分片加密，不需要填充
	- 使用同一 (key, nonce) 顺序流式加密，分片输出
	"""
	key = _derive_aes128_key(password, meta.salt)
	# CTR 模式等价于流密码；nonce 必须与密钥配对唯一
	cipher = AES.new(key, AES.MODE_CTR, nonce=meta.nonce)
	buffer = bytearray(meta.header)
	with open(path, "rb") as f:
		while True:
			chunk = f.read(meta.chunk_size)
			if not chunk:
				break
			buffer.extend(cipher.encrypt(chunk))
			while len(buffer) >= meta.chunk_size:
				yield bytes(buffer[:meta.chunk_size])
				del buffer[:meta.chunk_size]
	if buffer:
		yield bytes(buffer)


def compute_encrypted_block_md5_list(path: str, password: str, meta: EncryptionMeta) -> tuple[list[str], int]:
	"""返回加密后每个分片的 MD5 列表与总字节数。"""
	md5s: list[str] = []
	total = 0
	for chunk in iter_encrypted_chunks(path, password, meta):
		total += len(chunk)
		md5s.append(hashlib.md5(chunk).hexdigest())
	return md5s, total


def read_encryption_header(fp: BinaryIO) -> EncryptionMeta:
	"""读取并解析加密文件头部，恢复解密参数。"""
	magic = fp.read(len(ENCRYPTED_MAGIC))
	if magic != ENCRYPTED_MAGIC:
		raise ValueError("加密文件格式不正确（magic 不匹配）")
	version = fp.read(1)
	if not version or version[0] != ENCRYPTED_VERSION:
		raise ValueError("加密文件版本不受支持")
	salt = fp.read(SALT_LEN)
	nonce = fp.read(NONCE_LEN)
	chunk_size_bytes = fp.read(4)
	original_size_bytes = fp.read(8)
	if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN or len(chunk_size_bytes) != 4 or len(original_size_bytes) != 8:
		raise ValueError("加密文件头部损坏")
	chunk_size = struct.unpack("<I", chunk_size_bytes)[0]
	original_size = struct.unpack("<Q", original_size_bytes)[0]
	header = _build_encryption_header(salt, nonce, chunk_size, original_size)
	return EncryptionMeta(
		salt=salt,
		nonce=nonce,
		chunk_size=chunk_size,
		original_size=original_size,
		header=header,
	)


def decrypt_file(input_path: str, output_path: str, password: str) -> None:
	"""解密 .encrypted 文件到指定输出路径。

	按头部给定的 salt/nonce/原始大小恢复 AES-CTR 明文流。
	"""
	with open(input_path, "rb") as f:
		meta = read_encryption_header(f)
		key = _derive_aes128_key(password, meta.salt)
		cipher = AES.new(key, AES.MODE_CTR, nonce=meta.nonce)
		with open(output_path, "wb") as out:
			while True:
				chunk = f.read(meta.chunk_size)
				if not chunk:
					break
				out.write(cipher.decrypt(chunk))
	if meta.original_size:
		actual_size = os.path.getsize(output_path)
		if actual_size != meta.original_size:
			with open(output_path, "rb+") as out:
				out.truncate(meta.original_size)


def encrypt_name(name: str, password: str) -> str:
	"""对文件名或目录名进行确定性加密。
	
	如果文件名以 .encrypted 结尾，则只加密前缀部分，保持后缀在最后。
	"""
	if not name:
		return name
	# 如果已经加密过，则不再加密，避免重复加密指定的 remotename
	if name.startswith(FILENAME_ENCRYPT_PREFIX):
		return name

	suffix = ""
	if name.endswith(ENCRYPTED_EXT):
		name = name[: -len(ENCRYPTED_EXT)]
		suffix = ENCRYPTED_EXT

	if not name:
		return suffix

	key = _derive_aes128_key(password, FILENAME_SALT)
	# 使用固定 nonce 以实现确定性加密（同一原始文件名对应同一加密后文件名）
	cipher = AES.new(key, AES.MODE_CTR, nonce=b"\x00" * NONCE_LEN)
	encrypted = cipher.encrypt(name.encode("utf-8"))
	# 使用 urlsafe base64 以确保网盘路径兼容性，去掉末尾的 '='
	return FILENAME_ENCRYPT_PREFIX + base64.urlsafe_b64encode(encrypted).decode("utf-8").rstrip("=") + suffix


def decrypt_name(encrypted_name: str, password: str) -> str:
	"""对加密的文件名或目录名进行解密。
	
	如果加密文件名以 .encrypted 结尾，则剥离该后缀。
	返回解密后的原始名称（不含 .encrypted 后缀）。
	"""
	if encrypted_name.endswith(ENCRYPTED_EXT):
		encrypted_name = encrypted_name[: -len(ENCRYPTED_EXT)]

	if not encrypted_name.startswith(FILENAME_ENCRYPT_PREFIX):
		return encrypted_name

	key = _derive_aes128_key(password, FILENAME_SALT)
	encoded = encrypted_name[len(FILENAME_ENCRYPT_PREFIX) :]
	# 补齐 base64 padding
	padding = "=" * (4 - len(encoded) % 4)
	try:
		encrypted = base64.urlsafe_b64decode(encoded + padding)
		cipher = AES.new(key, AES.MODE_CTR, nonce=b"\x00" * NONCE_LEN)
		decrypted = cipher.decrypt(encrypted)
		return decrypted.decode("utf-8")
	except Exception:
		# 解密失败则返回原始串
		return encrypted_name


def encrypt_path(path: str, password: str) -> str:
	"""对路径进行分段加密。
	
	例如 "a/b/c.txt" -> "NDB64_xxx/NDB64_yyy/NDB64_zzz"
	
	针对百度网盘特殊处理：
	- 不加密 /apps 目录以及紧随其后的应用名称目录
	- 不加密已经包含 NDB64_ 前缀的部分（例如用户指定的 remotename）
	"""
	if not path:
		return path
	# 统一使用正斜杠并分割
	parts = path.replace("\\", "/").split("/")
	encrypted_parts = []
	
	# 识别百度网盘标准路径格式 /apps/AppName/...
	skip_count = 0
	is_absolute = path.startswith("/")
	if is_absolute and len(parts) > 2 and parts[1] == "apps":
		skip_count = 3  # "", "apps", "app_name"
	elif not is_absolute and len(parts) > 1 and parts[0] == "apps":
		skip_count = 2  # "apps", "app_name"

	for i, p in enumerate(parts):
		if not p:
			encrypted_parts.append("")
			continue
		
		# 在跳过范围内，或者已经加密过，则保持原样
		if i < skip_count or p.startswith(FILENAME_ENCRYPT_PREFIX):
			encrypted_parts.append(p)
			continue
			
		encrypted_parts.append(encrypt_name(p, password))
	return "/".join(encrypted_parts)


def decrypt_path(path: str, password: str) -> str:
	"""对路径进行分段解密。"""
	if not path:
		return path
	parts = path.replace("\\", "/").split("/")
	decrypted_parts = []
	for p in parts:
		if not p:
			decrypted_parts.append("")
			continue
		decrypted_parts.append(decrypt_name(p, password))
	return "/".join(decrypted_parts)
