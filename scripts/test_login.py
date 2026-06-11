"""登录测试脚本：API Login + Web 登录页。"""
import sys
sys.path.insert(0, "src")

import requests

BASE = "http://127.0.0.1:8000"

def main():
    print("=== 1. 健康检查 ===")
    r = requests.get(f"{BASE}/health", timeout=5)
    print(f"  GET /health -> {r.status_code} {r.json()}")
    assert r.status_code == 200

    print("\n=== 2. API Login（正确凭证 tenant-1 / user1 / pin-111）===")
    r = requests.post(
        f"{BASE}/v1/command",
        json={
            "version": "1.0",
            "request_id": "login-ok",
            "command_code": "Login",
            "payload": {"tenant_id": "tenant-1", "user_id": "user1", "pin_or_password": "pin-111"},
        },
        timeout=5,
    )
    print(f"  状态: {r.status_code}")
    data = r.json()
    print(f"  status_code: {data.get('status_code')}")
    print(f"  payload: {data.get('payload')}")
    assert data.get("status_code") == "SUCCESS"
    assert "session_id" in data.get("payload", {})

    print("\n=== 3. API Login（错误 PIN）===")
    r = requests.post(
        f"{BASE}/v1/command",
        json={
            "version": "1.0",
            "request_id": "login-bad",
            "command_code": "Login",
            "payload": {"tenant_id": "tenant-1", "user_id": "user1", "pin_or_password": "wrong"},
        },
        timeout=5,
    )
    data = r.json()
    print(f"  status_code: {data.get('status_code')}")
    assert data.get("status_code") == "INVALID_CREDENTIAL"

    print("\n=== 4. Web 登录页 GET ===")
    r = requests.get(f"{BASE}/web/login", timeout=5)
    print(f"  GET /web/login -> {r.status_code}")
    assert r.status_code == 200
    assert "登录" in r.text or "login" in r.text.lower()

    print("\n=== 5. Web 表单登录（user1）===")
    r = requests.post(
        f"{BASE}/web/login",
        data={"tenant_id": "tenant-1", "user_id": "user1", "pin": "pin-111"},
        allow_redirects=True,
        timeout=5,
    )
    print(f"  最终状态: {r.status_code}, 最终 URL: {r.url}")
    assert r.status_code == 200
    assert "/web/user" in r.url

    print("\n=== 6. Web 表单登录（auditor1 管理员）===")
    r = requests.post(
        f"{BASE}/web/login",
        data={"tenant_id": "tenant-1", "user_id": "auditor1", "pin": "pin-audit-1"},
        allow_redirects=True,
        timeout=5,
    )
    print(f"  最终状态: {r.status_code}, 最终 URL: {r.url}")
    assert r.status_code == 200
    assert "/web/admin" in r.url

    print("\n全部登录测试通过。")

if __name__ == "__main__":
    main()
