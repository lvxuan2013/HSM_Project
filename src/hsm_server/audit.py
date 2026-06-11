"""审计日志：按租户隔离、追加写入。"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AuditEntry:
    timestamp: str  # ISO8601
    tenant_id: str
    user_id: str
    session_id: str | None
    command_code: str
    request_id: str
    result: str  # success / failure
    error_code: str | None
    object_ref: str | None  # key_id etc, no sensitive data


def _ts() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time()))


class AuditLog:
    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []
        self._by_tenant: dict[str, list[int]] = {}  # tenant_id -> indices

    def append(
        self,
        tenant_id: str,
        user_id: str,
        session_id: str | None,
        command_code: str,
        request_id: str,
        result: str,
        error_code: str | None = None,
        object_ref: str | None = None,
    ) -> None:
        entry = AuditEntry(
            timestamp=_ts(),
            tenant_id=tenant_id,
            user_id=user_id,
            session_id=session_id,
            command_code=command_code,
            request_id=request_id,
            result=result,
            error_code=error_code,
            object_ref=object_ref,
        )
        idx = len(self._entries)
        self._entries.append(entry)
        if tenant_id not in self._by_tenant:
            self._by_tenant[tenant_id] = []
        self._by_tenant[tenant_id].append(idx)

    def get_entries(
        self,
        tenant_id: str,
        from_time: str | None = None,
        to_time: str | None = None,
        command_filter: str | None = None,
        max_count: int = 100,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """返回该租户的审计条目（分页），以及 next_cursor。"""
        indices = self._by_tenant.get(tenant_id, [])
        out: list[dict[str, Any]] = []
        start = 0
        if cursor:
            try:
                start = int(cursor, 10)
            except ValueError:
                start = 0
        for i in range(start, min(start + max_count + 1, len(indices))):
            if i >= len(indices):
                break
            idx = indices[i]
            e = self._entries[idx]
            if command_filter and e.command_code != command_filter:
                continue
            if from_time and e.timestamp < from_time:
                continue
            if to_time and e.timestamp > to_time:
                continue
            out.append({
                "timestamp": e.timestamp,
                "tenant_id": e.tenant_id,
                "user_id": e.user_id,
                "session_id": e.session_id,
                "command_code": e.command_code,
                "request_id": e.request_id,
                "result": e.result,
                "error_code": e.error_code,
                "object_ref": e.object_ref,
            })
            if len(out) >= max_count:
                next_cursor = str(i + 1)
                return out, next_cursor
        return out, None
