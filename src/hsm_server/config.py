"""配置：API Key 与租户 PIN 的预置（演示用，生产应走外部存储）。"""
from __future__ import annotations

# 演示用：tenant_id -> (user_id -> pin)
# 实际应由管理员配置或从外部系统加载
TENANT_USERS: dict[str, dict[str, str]] = {
    "tenant-1": {"user1": "pin-111", "auditor1": "pin-audit-1"},
    "tenant-2": {"user2": "pin-222"},
}

# 具备审计员权限的用户（可调用 GetAuditLog）
AUDITOR_USERS: set[tuple[str, str]] = {("tenant-1", "auditor1")}

# 演示用 API Key：key -> (tenant_id, user_id)
API_KEYS: dict[str, tuple[str, str]] = {
    "demo-api-key-tenant1": ("tenant-1", "user1"),
    "demo-api-key-auditor1": ("tenant-1", "auditor1"),
    "demo-api-key-tenant2": ("tenant-2", "user2"),
}

# 协议版本
PROTOCOL_VERSION = "1.0"

# 会话空闲超时（秒）
SESSION_IDLE_TIMEOUT = 3600
SESSION_ABSOLUTE_TIMEOUT = 86400
