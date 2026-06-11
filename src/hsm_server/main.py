"""云 HSM 服务入口：JSON over HTTPS 命令接口。"""
from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass

from fastapi import FastAPI, Header, Request, Form
from fastapi.responses import JSONResponse, HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from .audit import AuditLog
from .commands import CommandProcessor
from .key_store import GlobalKeyStore
from .models import HSMRequest
from .session_store import SessionStore
from .config import SESSION_IDLE_TIMEOUT, SESSION_ABSOLUTE_TIMEOUT, AUDITOR_USERS

# 全局存储（单进程演示；生产可用 Redis/DB）
session_store = SessionStore(
    idle_timeout=SESSION_IDLE_TIMEOUT,
    absolute_timeout=SESSION_ABSOLUTE_TIMEOUT,
)
key_store = GlobalKeyStore()
audit_log = AuditLog()
processor = CommandProcessor(session_store, key_store, audit_log)

templates = Jinja2Templates(directory="src/hsm_server/templates")


@dataclass
class WebUser:
    tenant_id: str
    user_id: str
    role: str
    session_id: str


def get_web_user(request: Request) -> WebUser | None:
    cookie = request.cookies.get("hsm_web_user")
    if not cookie:
        return None
    parts = cookie.split(":")
    if len(parts) != 4:
        return None
    return WebUser(tenant_id=parts[0], user_id=parts[1], role=parts[2], session_id=parts[3])


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    # 关闭时可选清理
    pass


app = FastAPI(
    title="云 HSM 服务",
    description="依据《云HSM设计方案》与《云HSM用户使用指导》实现的命令接口",
    version="1.0",
    lifespan=lifespan,
)


@app.post("/v1/command", response_model=None)
async def command(
    body: HSMRequest,
    request: Request,
    x_api_key: str | None = Header(None, alias="X-API-Key"),
):
    """统一命令入口：请求体为 HSM 协议请求，支持 API Key 或 body 内 auth_token（session_id）。"""
    req = body.model_dump()
    if x_api_key and not req.get("auth_token"):
        req["auth_token"] = x_api_key
    result = processor.process(req)
    return JSONResponse(content=result)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/web/login", response_class=HTMLResponse)
async def web_login_get(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "error": None})


@app.post("/web/login", response_class=HTMLResponse)
async def web_login_post(
    request: Request,
    tenant_id: str = Form(...),
    user_id: str = Form(...),
    pin: str = Form(...),
):
    req = {
        "version": "1.0",
        "request_id": "web-login",
        "command_code": "Login",
        "payload": {"tenant_id": tenant_id, "user_id": user_id, "pin_or_password": pin},
    }
    resp = processor.process(req)
    if resp.get("status_code") != "SUCCESS":
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "登录失败，请检查租户/用户/PIN"},
        )
    session_id = resp["payload"]["session_id"]
    role = "admin" if (tenant_id, user_id) in AUDITOR_USERS else "user"
    cookie_val = f"{tenant_id}:{user_id}:{role}:{session_id}"
    target = "/web/admin" if role == "admin" else "/web/user"
    response = RedirectResponse(url=target, status_code=303)
    response.set_cookie("hsm_web_user", cookie_val, httponly=True)
    return response


@app.get("/web/logout")
async def web_logout():
    response = RedirectResponse(url="/web/login", status_code=303)
    response.delete_cookie("hsm_web_user")
    return response


@app.get("/web/admin", response_class=HTMLResponse)
async def web_admin_get(request: Request):
    user = get_web_user(request)
    if not user or user.role != "admin":
        return RedirectResponse(url="/web/login", status_code=303)
    return templates.TemplateResponse(
        "admin.html",
        {"request": request, "user": user, "result": None},
    )


@app.post("/web/admin/generate_kek", response_class=HTMLResponse)
async def web_admin_generate_kek(
    request: Request,
    label: str = Form("kek"),
):
    user = get_web_user(request)
    if not user or user.role != "admin":
        return RedirectResponse(url="/web/login", status_code=303)
    req = {
        "version": "1.0",
        "request_id": "web-gen-kek",
        "auth_token": user.session_id,
        "command_code": "GenerateKey",
        "payload": {"algorithm": "AES-256-GCM", "length": 256, "label": label, "exportable": True},
    }
    resp = processor.process(req)
    return templates.TemplateResponse(
        "admin.html",
        {"request": request, "user": user, "result": resp},
    )


@app.get("/web/user", response_class=HTMLResponse)
async def web_user_get(request: Request):
    user = get_web_user(request)
    if not user:
        return RedirectResponse(url="/web/login", status_code=303)
    return templates.TemplateResponse(
        "user.html",
        {"request": request, "user": user, "result": None},
    )


@app.post("/web/user", response_class=HTMLResponse)
async def web_user_post(
    request: Request,
    action: str = Form(...),
    label: str = Form(""),
    key_handle: str = Form(""),
    kek_handle: str = Form(""),
    wrapped_key_blob: str = Form(""),
    key_hex: str = Form(""),
    algorithm: str = Form(""),
    mode: str = Form(""),
    plaintext_b64: str = Form(""),
    ciphertext_b64: str = Form(""),
    iv_b64: str = Form(""),
    tag_b64: str = Form(""),
    data_b64: str = Form(""),
    mac_b64: str = Form(""),
    signature_b64: str = Form(""),
    digest_algorithm: str = Form("SHA-256"),
    key_type: str = Form("EC"),
    rsa_bits: str = Form("2048"),
    curve: str = Form("P-256"),
    subject_name: str = Form(""),
    validity_days: str = Form("365"),
    ca_key_handle: str = Form(""),
    public_key_handle: str = Form(""),
    cert_b64: str = Form(""),
    cert_id: str = Form(""),
):
    user = get_web_user(request)
    if not user:
        return RedirectResponse(url="/web/login", status_code=303)

    result: dict | None = None
    base_req = {"version": "1.0", "auth_token": user.session_id}

    if action == "generate_data_key":
        result = processor.process({**base_req, "request_id": "web-gen-data", "command_code": "GenerateKey",
            "payload": {"algorithm": "AES-256-GCM", "length": 256, "label": label or "data-key", "exportable": True}})
    elif action == "wrap_key":
        result = processor.process({**base_req, "request_id": "web-wrap", "command_code": "WrapKey",
            "payload": {"key_handle": key_handle, "kek_handle": kek_handle}})
    elif action == "unwrap_key":
        result = processor.process({**base_req, "request_id": "web-unwrap", "command_code": "UnwrapKey",
            "payload": {"wrapped_key_blob": wrapped_key_blob, "kek_handle": kek_handle, "label": label or "imported"}})
    elif action == "import_hex_key":
        result = processor.process({**base_req, "request_id": "web-import", "command_code": "ImportKey",
            "payload": {"key_hex": key_hex, "algorithm": algorithm or "AES-256-GCM", "label": label or "injected"}})
    elif action == "encrypt":
        algo = algorithm or "AES-256-GCM"
        pl = {"key_handle": key_handle, "algorithm": algo, "plaintext": plaintext_b64}
        if iv_b64:
            pl["iv"] = iv_b64
        if tag_b64:
            pl["tag"] = tag_b64
        result = processor.process({**base_req, "request_id": "web-enc", "command_code": "Encrypt", "payload": pl})
    elif action == "decrypt":
        pl = {"key_handle": key_handle, "algorithm": algorithm or "AES-256-GCM", "ciphertext": ciphertext_b64}
        if iv_b64:
            pl["iv"] = iv_b64
        if tag_b64:
            pl["tag"] = tag_b64
        result = processor.process({**base_req, "request_id": "web-dec", "command_code": "Decrypt", "payload": pl})
    elif action == "digest":
        result = processor.process({**base_req, "request_id": "web-digest", "command_code": "Digest",
            "payload": {"algorithm": digest_algorithm or "SHA-256", "data": data_b64}})
    elif action == "mac":
        result = processor.process({**base_req, "request_id": "web-mac", "command_code": "MAC",
            "payload": {"key_handle": key_handle, "algorithm": algorithm or "HMAC-SHA256", "data": data_b64}})
    elif action == "verify_mac":
        result = processor.process({**base_req, "request_id": "web-vmac", "command_code": "VerifyMAC",
            "payload": {"key_handle": key_handle, "algorithm": algorithm or "HMAC-SHA256", "data": data_b64, "mac": mac_b64}})
    elif action == "sign":
        result = processor.process({**base_req, "request_id": "web-sign", "command_code": "Sign",
            "payload": {"key_handle": key_handle, "algorithm": algorithm or "ECDSA", "digest_or_data": data_b64}})
    elif action == "verify":
        result = processor.process({**base_req, "request_id": "web-verify", "command_code": "Verify",
            "payload": {"key_handle": key_handle, "algorithm": algorithm or "ECDSA", "digest_or_data": data_b64, "signature": signature_b64 or mac_b64}})
    elif action == "generate_key_pair_rsa":
        result = processor.process({**base_req, "request_id": "web-gen-rsa", "command_code": "GenerateKeyPair",
            "payload": {"key_type": "RSA", "algorithm": "RSA-OAEP", "params": {"bits": int(rsa_bits or 2048)}, "label": label or "rsa-key"}})
    elif action == "generate_key_pair_ec":
        result = processor.process({**base_req, "request_id": "web-gen-ec", "command_code": "GenerateKeyPair",
            "payload": {"key_type": "EC", "algorithm": "ECDSA", "params": {"curve": curve or "P-256"}, "label": label or "ec-key"}})
    elif action == "list_keys":
        result = processor.process({**base_req, "request_id": "web-list-k", "command_code": "ListKeys",
            "payload": {"max_count": 100}})
    elif action == "store_cert":
        result = processor.process({**base_req, "request_id": "web-store-cert", "command_code": "StoreCertificate",
            "payload": {"cert_b64": cert_b64, "subject": subject_name or "CN=stored", "issuer": "CN=unknown", "key_handle": key_handle or None}})
    elif action == "sign_cert":
        result = processor.process({**base_req, "request_id": "web-sign-cert", "command_code": "SignCertificateRequest",
            "payload": {"ca_key_handle": ca_key_handle, "subject_name": subject_name or "CN=user", "validity_days": int(validity_days or 365), "public_key_handle": public_key_handle}})
    elif action == "list_certs":
        result = processor.process({**base_req, "request_id": "web-list-c", "command_code": "ListCertificates",
            "payload": {"max_count": 100}})
    elif action == "get_cert":
        result = processor.process({**base_req, "request_id": "web-get-c", "command_code": "GetCertificate",
            "payload": {"cert_id": cert_id}})

    return templates.TemplateResponse(
        "user.html",
        {"request": request, "user": user, "result": result},
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
