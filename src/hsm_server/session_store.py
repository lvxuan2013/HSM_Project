"""会话存储：按 session_id 绑定 tenant_id、user_id，支持超时。"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field


@dataclass
class Session:
    session_id: str
    tenant_id: str
    user_id: str
    created_at: float = field(default_factory=time.time)
    last_used_at: float = field(default_factory=time.time)

    def touch(self) -> None:
        self.last_used_at = time.time()


class SessionStore:
    def __init__(self, idle_timeout: int = 3600, absolute_timeout: int = 86400):
        self._sessions: dict[str, Session] = {}
        self.idle_timeout = idle_timeout
        self.absolute_timeout = absolute_timeout

    def create(self, tenant_id: str, user_id: str) -> str:
        session_id = secrets.token_urlsafe(32)
        self._sessions[session_id] = Session(
            session_id=session_id, tenant_id=tenant_id, user_id=user_id
        )
        return session_id

    def get(self, session_id: str) -> Session | None:
        s = self._sessions.get(session_id)
        if not s:
            return None
        now = time.time()
        if now - s.last_used_at > self.idle_timeout:
            del self._sessions[session_id]
            return None
        if now - s.created_at > self.absolute_timeout:
            del self._sessions[session_id]
            return None
        s.touch()
        return s

    def delete(self, session_id: str) -> bool:
        if session_id in self._sessions:
            del self._sessions[session_id]
            return True
        return False
