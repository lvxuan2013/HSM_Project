"""分区密钥存储：每个租户一个命名空间，key_handle -> 密钥材料或句柄。"""
from __future__ import annotations

import base64
import secrets
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class KeyKind(str, Enum):
    SYMMETRIC = "symmetric"
    PRIVATE = "private"
    PUBLIC = "public"


@dataclass
class StoredKey:
    key_id: str
    key_handle: str
    kind: KeyKind
    algorithm: str
    length: int | None
    label: str
    created_at: str
    raw: Any  # bytes for symmetric, or cryptography key object
    exportable: bool = False
    # 密钥对时，同一 key_id 下 private 与 public 成对
    pair_handle: str | None = None


def _key_id() -> str:
    return secrets.token_hex(8)


def _key_handle() -> str:
    return "k-" + secrets.token_hex(12)


class PartitionKeyStore:
    """单分区（单租户）密钥库 + 证书存储。"""

    def __init__(self, partition_id: str) -> None:
        self.partition_id = partition_id
        self._by_handle: dict[str, StoredKey] = {}
        self._by_id: dict[str, list[StoredKey]] = {}  # key_id -> [private, public] or [symmetric]
        self._certs: dict[str, dict] = {}  # cert_id -> {cert_id, cert_b64, subject, issuer, key_handle, created_at}

    def add_symmetric(self, algorithm: str, length: int, label: str, raw: bytes, exportable: bool = False) -> tuple[str, str]:
        key_id = _key_id()
        key_handle = _key_handle()
        import time
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        k = StoredKey(
            key_id=key_id,
            key_handle=key_handle,
            kind=KeyKind.SYMMETRIC,
            algorithm=algorithm,
            length=length,
            label=label,
            created_at=created,
            raw=raw,
            exportable=exportable,
        )
        self._by_handle[key_handle] = k
        self._by_id[key_id] = [k]
        return key_handle, key_id

    def add_key_pair(self, algorithm: str, label: str, public_raw: Any, private_raw: Any, exportable: bool = False) -> tuple[str, str, str, str]:
        key_id = _key_id()
        pub_handle = _key_handle()
        priv_handle = _key_handle()
        import time
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        pub = StoredKey(
            key_id=key_id,
            key_handle=pub_handle,
            kind=KeyKind.PUBLIC,
            algorithm=algorithm,
            length=None,
            label=label,
            created_at=created,
            raw=public_raw,
            exportable=True,
            pair_handle=priv_handle,
        )
        priv = StoredKey(
            key_id=key_id,
            key_handle=priv_handle,
            kind=KeyKind.PRIVATE,
            algorithm=algorithm,
            length=None,
            label=label,
            created_at=created,
            raw=private_raw,
            exportable=exportable,
            pair_handle=pub_handle,
        )
        self._by_handle[pub_handle] = pub
        self._by_handle[priv_handle] = priv
        self._by_id[key_id] = [priv, pub]
        return pub_handle, priv_handle, key_id, key_id

    def get(self, key_handle: str) -> StoredKey | None:
        return self._by_handle.get(key_handle)

    def get_by_id(self, key_id: str) -> list[StoredKey]:
        return self._by_id.get(key_id, [])

    def delete(self, key_handle_or_id: str) -> bool:
        if key_handle_or_id in self._by_handle:
            k = self._by_handle[key_handle_or_id]
            del self._by_handle[k.key_handle]
            if k.pair_handle and k.pair_handle in self._by_handle:
                k2 = self._by_handle[k.pair_handle]
                del self._by_handle[k.pair_handle]
            lst = self._by_id.get(k.key_id, [])
            for x in lst:
                if x.key_handle in self._by_handle:
                    del self._by_handle[x.key_handle]
            if k.key_id in self._by_id:
                del self._by_id[k.key_id]
            return True
        if key_handle_or_id in self._by_id:
            for k in self._by_id[key_handle_or_id]:
                del self._by_handle[k.key_handle]
            del self._by_id[key_handle_or_id]
            return True
        return False

    def list_keys(
        self,
        filter_algorithm: str | None = None,
        filter_label: str | None = None,
        max_count: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        seen_ids: set[str] = set()
        out: list[dict[str, Any]] = []
        keys = list(self._by_handle.values())
        start = 0
        if cursor:
            try:
                start = int(cursor, 10)
            except ValueError:
                pass
        for i in range(start, len(keys)):
            if len(out) >= max_count:
                return out, str(i)
            k = keys[i]
            if k.key_id in seen_ids and k.kind == KeyKind.PUBLIC:
                continue
            if k.kind == KeyKind.PRIVATE or k.kind == KeyKind.SYMMETRIC:
                seen_ids.add(k.key_id)
            if filter_algorithm and k.algorithm != filter_algorithm:
                continue
            if filter_label and filter_label not in k.label:
                continue
            out.append({
                "key_id": k.key_id,
                "key_handle": k.key_handle,
                "algorithm": k.algorithm,
                "label": k.label,
                "created_at": k.created_at,
            })
        return out, None

    def add_certificate(self, cert_der: bytes, subject: str, issuer: str, key_handle: str | None = None) -> str:
        import time
        cert_id = _key_id()
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._certs[cert_id] = {
            "cert_id": cert_id,
            "cert_b64": base64.b64encode(cert_der).decode("ascii"),
            "subject": subject,
            "issuer": issuer,
            "key_handle": key_handle,
            "created_at": created,
        }
        return cert_id

    def get_certificate(self, cert_id: str) -> dict | None:
        return self._certs.get(cert_id)

    def list_certificates(self, max_count: int = 50) -> list[dict]:
        return list(self._certs.values())[:max_count]


class GlobalKeyStore:
    """全局：租户 -> PartitionKeyStore。"""

    def __init__(self) -> None:
        self._partitions: dict[str, PartitionKeyStore] = {}

    def partition(self, tenant_id: str) -> PartitionKeyStore:
        if tenant_id not in self._partitions:
            self._partitions[tenant_id] = PartitionKeyStore(partition_id=tenant_id)
        return self._partitions[tenant_id]
