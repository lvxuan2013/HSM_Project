"""命令与 API 集成测试：Login、密钥、加解密、签名、摘要、审计。"""
import base64
import pytest
from httpx import ASGITransport, AsyncClient

from hsm_server.main import app


@pytest.fixture
async def client():
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as ac:
        yield ac


@pytest.fixture
def api_key():
    return "demo-api-key-tenant1"


@pytest.fixture
def api_key_auditor():
    return "demo-api-key-auditor1"


async def test_health(client):
    r = await client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


async def test_unauthorized_without_token(client):
    r = await client.post(
        "/v1/command",
        json={
            "request_id": "req-1",
            "command_code": "GetSessionInfo",
            "payload": {},
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["status_code"] == "UNAUTHORIZED"


async def test_login_success(client):
    r = await client.post(
        "/v1/command",
        json={
            "request_id": "req-login",
            "command_code": "Login",
            "payload": {
                "tenant_id": "tenant-1",
                "user_id": "user1",
                "pin_or_password": "pin-111",
            },
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["status_code"] == "SUCCESS"
    assert "session_id" in body["payload"]


async def test_login_invalid_credential(client):
    r = await client.post(
        "/v1/command",
        json={
            "request_id": "req-login-bad",
            "command_code": "Login",
            "payload": {
                "tenant_id": "tenant-1",
                "user_id": "user1",
                "pin_or_password": "wrong-pin",
            },
        },
    )
    assert r.status_code == 200
    assert r.json()["status_code"] == "INVALID_CREDENTIAL"


async def test_get_session_info_with_api_key(client, api_key):
    r = await client.post(
        "/v1/command",
        json={
            "request_id": "req-session",
            "auth_token": api_key,
            "command_code": "GetSessionInfo",
            "payload": {},
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["status_code"] == "SUCCESS"
    assert body["payload"]["tenant_id"] == "tenant-1"
    assert body["payload"]["user_id"] == "user1"


async def test_generate_key_and_encrypt_decrypt(client, api_key):
    # 生成 AES 密钥
    r = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key},
        json={
            "request_id": "req-gen",
            "command_code": "GenerateKey",
            "payload": {"algorithm": "AES-256-GCM", "length": 256, "label": "test-key"},
        },
    )
    assert r.status_code == 200
    assert r.json()["status_code"] == "SUCCESS"
    key_handle = r.json()["payload"]["key_handle"]
    assert key_handle

    # 加密
    plaintext = base64.b64encode(b"hello world").decode()
    r2 = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key},
        json={
            "request_id": "req-enc",
            "command_code": "Encrypt",
            "payload": {
                "key_handle": key_handle,
                "algorithm": "AES-256-GCM",
                "plaintext": plaintext,
            },
        },
    )
    assert r2.status_code == 200
    assert r2.json()["status_code"] == "SUCCESS"
    ct = r2.json()["payload"]["ciphertext"]
    iv = r2.json()["payload"]["iv"]
    tag = r2.json()["payload"]["tag"]

    # 解密
    r3 = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key},
        json={
            "request_id": "req-dec",
            "command_code": "Decrypt",
            "payload": {
                "key_handle": key_handle,
                "algorithm": "AES-256-GCM",
                "ciphertext": ct,
                "iv": iv,
                "tag": tag,
            },
        },
    )
    assert r3.status_code == 200
    assert r3.json()["status_code"] == "SUCCESS"
    dec_b64 = r3.json()["payload"]["plaintext"]
    assert base64.b64decode(dec_b64) == b"hello world"


async def test_generate_keypair_sign_verify(client, api_key):
    r = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key},
        json={
            "request_id": "req-genpair",
            "command_code": "GenerateKeyPair",
            "payload": {"key_type": "EC", "algorithm": "ECDSA", "params": {"curve": "P-256"}, "label": "ec-key"},
        },
    )
    assert r.status_code == 200
    assert r.json()["status_code"] == "SUCCESS"
    priv_handle = r.json()["payload"]["private_handle"]
    pub_handle = r.json()["payload"]["public_handle"]

    data_b64 = base64.b64encode(b"message to sign").decode()
    r2 = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key},
        json={
            "request_id": "req-sign",
            "command_code": "Sign",
            "payload": {"key_handle": priv_handle, "algorithm": "ECDSA", "digest_or_data": data_b64},
        },
    )
    assert r2.status_code == 200
    assert r2.json()["status_code"] == "SUCCESS"
    sig = r2.json()["payload"]["signature"]

    r3 = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key},
        json={
            "request_id": "req-verify",
            "command_code": "Verify",
            "payload": {
                "key_handle": pub_handle,
                "algorithm": "ECDSA",
                "digest_or_data": data_b64,
                "signature": sig,
            },
        },
    )
    assert r3.status_code == 200
    assert r3.json()["status_code"] == "SUCCESS"
    assert r3.json()["payload"]["valid"] is True


async def test_digest(client, api_key):
    data_b64 = base64.b64encode(b"input data").decode()
    r = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key},
        json={
            "request_id": "req-digest",
            "command_code": "Digest",
            "payload": {"algorithm": "SHA-256", "data": data_b64},
        },
    )
    assert r.status_code == 200
    assert r.json()["status_code"] == "SUCCESS"
    assert "digest" in r.json()["payload"]


async def test_list_keys(client, api_key):
    r = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key},
        json={
            "request_id": "req-list",
            "command_code": "ListKeys",
            "payload": {"max_count": 10},
        },
    )
    assert r.status_code == 200
    assert r.json()["status_code"] == "SUCCESS"
    assert "key_ids" in r.json()["payload"]


async def test_tenant_isolation(client, api_key):
    """租户 1 的密钥在租户 2 不可见。"""
    key_tenant1 = "demo-api-key-tenant1"
    key_tenant2 = "demo-api-key-tenant2"
    # 租户 1 生成密钥
    r1 = await client.post(
        "/v1/command",
        headers={"X-API-Key": key_tenant1},
        json={
            "request_id": "req-t1-gen",
            "command_code": "GenerateKey",
            "payload": {"label": "tenant1-only", "algorithm": "AES-256-GCM"},
        },
    )
    assert r1.json()["status_code"] == "SUCCESS"
    handle_t1 = r1.json()["payload"]["key_handle"]
    # 租户 2 用该 handle 解密应得到 KEY_NOT_FOUND（不同分区）
    r2 = await client.post(
        "/v1/command",
        headers={"X-API-Key": key_tenant2},
        json={
            "request_id": "req-t2-dec",
            "command_code": "Decrypt",
            "payload": {
                "key_handle": handle_t1,
                "ciphertext": "YQ==",
                "iv": "AAAAAAAAAAAAAAAAAAAAAA==",
                "tag": "AAAAAAAAAAAAAAAAAAAAAA==",
            },
        },
    )
    assert r2.json()["status_code"] == "KEY_NOT_FOUND"


async def test_get_audit_log_forbidden_for_non_auditor(client, api_key):
    """非审计员不能查审计日志。"""
    r = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key},
        json={
            "request_id": "req-audit",
            "command_code": "GetAuditLog",
            "payload": {"max_count": 10},
        },
    )
    assert r.status_code == 200
    assert r.json()["status_code"] == "FORBIDDEN"


async def test_get_audit_log_success_for_auditor(client, api_key_auditor):
    """审计员可查询本租户审计日志。"""
    r = await client.post(
        "/v1/command",
        headers={"X-API-Key": api_key_auditor},
        json={
            "request_id": "req-audit",
            "command_code": "GetAuditLog",
            "payload": {"max_count": 10},
        },
    )
    assert r.status_code == 200
    assert r.json()["status_code"] == "SUCCESS"
    assert "entries" in r.json()["payload"]
