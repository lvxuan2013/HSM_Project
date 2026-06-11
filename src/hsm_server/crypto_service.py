"""密码运算：AES-GCM/CBC、TDES、RSA、ECDSA、摘要、HMAC、CMAC、证书签发。"""
from __future__ import annotations

import base64
import hashlib
import hmac as hm
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.backends import default_backend
from cryptography import x509
from cryptography.x509.oid import NameOID
from datetime import datetime, timedelta

from .key_store import StoredKey, KeyKind


def _b64_decode(s: str) -> bytes:
    return base64.b64decode(s)


def _b64_encode(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


# ---------- 摘要 ----------

DIGEST_ALGOS: dict[str, Any] = {
    "SHA-256": hashes.SHA256(),
    "SHA-384": hashes.SHA384(),
    "SHA-512": hashes.SHA512(),
    "SHA-224": hashes.SHA224(),
}


def digest(algorithm: str, data_b64: str) -> str:
    data = _b64_decode(data_b64)
    algo = DIGEST_ALGOS.get(algorithm)
    if not algo:
        raise ValueError(f"Unsupported digest algorithm: {algorithm}")
    h = hashlib.new(algorithm.replace("-", "").lower(), data)
    return _b64_encode(h.digest())


# ---------- 对称加密 AES-GCM ----------

def aes_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes | None = None) -> tuple[bytes, bytes]:
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 128/192/256 bits")
    aes = AESGCM(key)
    ct = aes.encrypt(iv, plaintext, aad)
    # GCM 密文最后 16 字节为 tag
    tag = ct[-16:]
    ciphertext = ct[:-16]
    return ciphertext, tag


def aes_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes | None = None) -> bytes:
    aes = AESGCM(key)
    return aes.decrypt(iv, ciphertext + tag, aad)


# ---------- ECDSA 签名 ----------

def ecdsa_sign(private_key: Any, data_b64: str, algorithm: str = "ECDSA") -> str:
    data = _b64_decode(data_b64)
    # 若 data 较长则先做摘要（ECDSA 通常对摘要签名）
    if len(data) > 64:
        h = hashlib.sha256(data).digest()
    else:
        h = data
    sig = private_key.sign(h, ec.ECDSA(hashes.SHA256()))
    return _b64_encode(sig)


def ecdsa_verify(public_key: Any, data_b64: str, signature_b64: str, algorithm: str = "ECDSA") -> bool:
    data = _b64_decode(data_b64)
    if len(data) > 64:
        h = hashlib.sha256(data).digest()
    else:
        h = data
    sig = _b64_decode(signature_b64)
    try:
        public_key.verify(sig, h, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


# ---------- 密钥生成（供命令层调用） ----------

def generate_aes_key(bits: int = 256) -> bytes:
    if bits not in (128, 192, 256):
        bits = 256
    return AESGCM.generate_key(bit_length=bits)


def generate_ec_keypair(curve_name: str = "P-256") -> tuple[Any, Any]:
    curve = ec.SECP256R1()  # P-256
    if "384" in curve_name or "P-384" in curve_name:
        curve = ec.SECP384R1()
    elif "521" in curve_name or "P-521" in curve_name:
        curve = ec.SECP521R1()
    private = ec.generate_private_key(curve)
    public = private.public_key()
    return public, private


def get_raw_symmetric(stored: StoredKey) -> bytes:
    if stored.kind != KeyKind.SYMMETRIC:
        raise ValueError("Not a symmetric key")
    return stored.raw


def get_private_key(stored: StoredKey) -> Any:
    if stored.kind != KeyKind.PRIVATE:
        raise ValueError("Not a private key")
    return stored.raw


def get_public_key(stored: StoredKey) -> Any:
    if stored.kind == KeyKind.PUBLIC:
        return stored.raw
    if stored.kind == KeyKind.PRIVATE:
        return stored.raw.public_key()
    raise ValueError("Not a key pair")


# ---------- TDES-CBC ----------

def tdes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(key) not in (16, 24):
        raise ValueError("TDES key must be 16 or 24 bytes")
    if len(iv) != 8:
        raise ValueError("TDES IV must be 8 bytes")
    cipher = Cipher(algorithms.TripleDES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    pad_len = 8 - (len(plaintext) % 8)
    padded = plaintext + bytes([pad_len] * pad_len)
    return encryptor.update(padded) + encryptor.finalize()


def tdes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(key) not in (16, 24):
        raise ValueError("TDES key must be 16 or 24 bytes")
    if len(iv) != 8:
        raise ValueError("TDES IV must be 8 bytes")
    cipher = Cipher(algorithms.TripleDES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    out = decryptor.update(ciphertext) + decryptor.finalize()
    pad_len = out[-1]
    if pad_len > 8 or pad_len == 0:
        raise ValueError("Invalid padding")
    return out[:-pad_len]


# ---------- AES-CBC ----------

def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16/24/32 bytes")
    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)
    return encryptor.update(padded) + encryptor.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16/24/32 bytes")
    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    out = decryptor.update(ciphertext) + decryptor.finalize()
    pad_len = out[-1]
    if pad_len > 16 or pad_len == 0:
        raise ValueError("Invalid padding")
    return out[:-pad_len]


# ---------- RSA ----------

def generate_rsa_keypair(bits: int = 2048) -> tuple[Any, Any]:
    if bits not in (2048, 3072, 4096):
        bits = 2048
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits, backend=default_backend())
    return private.public_key(), private


def rsa_oaep_encrypt(public_key: Any, plaintext_b64: str) -> str:
    data = _b64_decode(plaintext_b64)
    ct = public_key.encrypt(data, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    return _b64_encode(ct)


def rsa_oaep_decrypt(private_key: Any, ciphertext_b64: str) -> str:
    ct = _b64_decode(ciphertext_b64)
    pt = private_key.decrypt(ct, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    return _b64_encode(pt)


def rsa_pss_sign(private_key: Any, data_b64: str) -> str:
    data = _b64_decode(data_b64)
    if len(data) > 64:
        h = hashlib.sha256(data).digest()
    else:
        h = data
    sig = private_key.sign(h, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    return _b64_encode(sig)


def rsa_pss_verify(public_key: Any, data_b64: str, signature_b64: str) -> bool:
    data = _b64_decode(data_b64)
    if len(data) > 64:
        h = hashlib.sha256(data).digest()
    else:
        h = data
    sig = _b64_decode(signature_b64)
    try:
        public_key.verify(sig, h, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        return True
    except Exception:
        return False


# ---------- HMAC ----------

def hmac_compute(key: bytes, data_b64: str, algorithm: str = "SHA-256") -> str:
    data = _b64_decode(data_b64)
    alg = algorithm.replace("HMAC-", "").replace("-", "").lower()
    if alg == "sha256":
        mac = hm.new(key, data, hashlib.sha256).digest()
    elif alg == "sha384":
        mac = hm.new(key, data, hashlib.sha384).digest()
    elif alg == "sha512":
        mac = hm.new(key, data, hashlib.sha512).digest()
    else:
        mac = hm.new(key, data, getattr(hashlib, alg)).digest()
    return _b64_encode(mac)


def hmac_verify(key: bytes, data_b64: str, mac_b64: str, algorithm: str = "SHA-256") -> bool:
    data = _b64_decode(data_b64)
    expected = _b64_decode(mac_b64)
    alg = algorithm.replace("HMAC-", "").replace("-", "").lower()
    if alg == "sha256":
        computed = hm.new(key, data, hashlib.sha256).digest()
    elif alg == "sha384":
        computed = hm.new(key, data, hashlib.sha384).digest()
    elif alg == "sha512":
        computed = hm.new(key, data, hashlib.sha512).digest()
    else:
        computed = hm.new(key, data, getattr(hashlib, alg)).digest()
    return hm.compare_digest(computed, expected)


# ---------- AES-CMAC (CBC-MAC with AES) ----------

def aes_cmac_compute(key: bytes, data_b64: str) -> str:
    data = _b64_decode(data_b64)
    c = CMAC(algorithms.AES(key), backend=default_backend())
    c.update(data)
    return _b64_encode(c.finalize())


def aes_cmac_verify(key: bytes, data_b64: str, mac_b64: str) -> bool:
    computed = aes_cmac_compute(key, data_b64)
    return hm.compare_digest(_b64_decode(computed), _b64_decode(mac_b64))


# ---------- 证书签发 ----------

def build_and_sign_certificate(
    subject_name: str,
    issuer_name: str,
    serial: int,
    validity_days: int,
    public_key: Any,
    signing_private_key: Any,
) -> bytes:
    from cryptography.x509 import CertificateBuilder
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_name)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)])
    now = datetime.utcnow()
    cert = (
        CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=validity_days))
        .sign(signing_private_key, hashes.SHA256(), default_backend())
    )
    return cert.public_bytes(serialization.Encoding.DER)
