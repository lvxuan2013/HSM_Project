"""协议模型：请求/响应、命令 payload。"""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class CommandCode(str, Enum):
    """命令码（与设计文档一致）。"""
    LOGIN = "Login"
    LOGOUT = "Logout"
    GET_SESSION_INFO = "GetSessionInfo"
    GENERATE_KEY = "GenerateKey"
    GENERATE_KEY_PAIR = "GenerateKeyPair"
    DELETE_KEY = "DeleteKey"
    GET_KEY_INFO = "GetKeyInfo"
    LIST_KEYS = "ListKeys"
    ENCRYPT = "Encrypt"
    DECRYPT = "Decrypt"
    SIGN = "Sign"
    VERIFY = "Verify"
    DIGEST = "Digest"
    GET_AUDIT_LOG = "GetAuditLog"


class StatusCode(str, Enum):
    SUCCESS = "SUCCESS"
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    INVALID_CREDENTIAL = "INVALID_CREDENTIAL"
    KEY_NOT_FOUND = "KEY_NOT_FOUND"
    OBJECT_NOT_FOUND = "OBJECT_NOT_FOUND"
    QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
    INVALID_PARAMETER = "INVALID_PARAMETER"
    UNSUPPORTED_ALGORITHM = "UNSUPPORTED_ALGORITHM"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"


# ---------- 请求/响应 ----------


class HSMRequest(BaseModel):
    version: str = "1.0"
    request_id: str = ""
    tenant_id: str | None = None
    auth_token: str | None = Field(None, description="API Key 或 session_id")
    command_code: str
    payload: dict[str, Any] = Field(default_factory=dict)


class HSMResponse(BaseModel):
    version: str = "1.0"
    request_id: str = ""
    status_code: str = StatusCode.SUCCESS
    error_code: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


# ---------- 各命令 Payload（部分字段） ----------


class LoginPayload(BaseModel):
    tenant_id: str
    user_id: str
    pin_or_password: str


class GenerateKeyPayload(BaseModel):
    key_type: str = "symmetric"
    algorithm: str = "AES-256-GCM"
    length: int | None = 256
    label: str = ""
    exportable: bool = False


class GenerateKeyPairPayload(BaseModel):
    key_type: str = "EC"
    algorithm: str = "ECDSA"
    params: dict[str, Any] = Field(default_factory=lambda: {"curve": "P-256"})
    label: str = ""


class KeyHandlePayload(BaseModel):
    key_handle: str | None = None
    key_id: str | None = None


class EncryptPayload(BaseModel):
    key_handle: str
    algorithm: str = "AES-256-GCM"
    iv: str | None = None  # base64
    plaintext: str  # base64
    aad: str | None = None  # base64


class DecryptPayload(BaseModel):
    key_handle: str
    algorithm: str = "AES-256-GCM"
    iv: str | None = None
    ciphertext: str  # base64
    tag: str | None = None  # base64
    aad: str | None = None


class SignPayload(BaseModel):
    key_handle: str
    algorithm: str = "ECDSA"
    digest_or_data: str  # base64
    options: dict[str, Any] = Field(default_factory=dict)


class VerifyPayload(BaseModel):
    key_handle: str
    algorithm: str = "ECDSA"
    digest_or_data: str
    signature: str  # base64


class DigestPayload(BaseModel):
    algorithm: str = "SHA-256"
    data: str  # base64


class GetAuditLogPayload(BaseModel):
    from_time: str | None = None  # ISO8601
    to_time: str | None = None
    command_filter: str | None = None
    max_count: int = 100
    cursor: str | None = None


class ListKeysPayload(BaseModel):
    filter_algorithm: str | None = None
    filter_label: str | None = None
    max_count: int = 50
    cursor: str | None = None
