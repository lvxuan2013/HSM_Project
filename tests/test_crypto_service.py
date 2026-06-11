"""密码服务单元测试。"""
import base64
import pytest
from hsm_server.crypto_service import (
    digest,
    aes_gcm_encrypt,
    aes_gcm_decrypt,
    generate_aes_key,
    generate_ec_keypair,
)


def test_digest_sha256():
    data = base64.b64encode(b"hello").decode()
    d = digest("SHA-256", data)
    assert d
    raw = base64.b64decode(d)
    assert len(raw) == 32


def test_digest_unsupported():
    with pytest.raises(ValueError, match="Unsupported"):
        digest("INVALID", base64.b64encode(b"x").decode())


def test_aes_gcm_roundtrip():
    key = generate_aes_key(256)
    iv = b"0123456789ab"
    pt = b"secret message"
    ct, tag = aes_gcm_encrypt(key, iv, pt)
    dec = aes_gcm_decrypt(key, iv, ct, tag)
    assert dec == pt


def test_aes_gcm_with_aad():
    key = generate_aes_key(256)
    iv = b"0123456789ab"
    aad = b"extra"
    pt = b"secret"
    ct, tag = aes_gcm_encrypt(key, iv, pt, aad)
    dec = aes_gcm_decrypt(key, iv, ct, tag, aad)
    assert dec == pt


def test_generate_ec_keypair():
    pub, priv = generate_ec_keypair("P-256")
    assert pub
    assert priv
    data = base64.b64encode(b"digest").decode()
    from hsm_server.crypto_service import ecdsa_sign, ecdsa_verify
    sig = ecdsa_sign(priv, data)
    assert ecdsa_verify(pub, data, sig)
