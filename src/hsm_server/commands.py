"""命令处理：认证解析 + 按命令码分发执行。"""
from __future__ import annotations

import base64
import json
import os
import time
from typing import Any

from .audit import AuditLog
from .config import API_KEYS, AUDITOR_USERS, TENANT_USERS
from .crypto_service import (
    digest as crypto_digest,
    aes_gcm_encrypt,
    aes_gcm_decrypt,
    aes_cbc_encrypt,
    aes_cbc_decrypt,
    tdes_cbc_encrypt,
    tdes_cbc_decrypt,
    ecdsa_sign,
    ecdsa_verify,
    generate_aes_key,
    generate_ec_keypair,
    generate_rsa_keypair,
    rsa_oaep_encrypt,
    rsa_oaep_decrypt,
    rsa_pss_sign,
    rsa_pss_verify,
    get_raw_symmetric,
    get_private_key,
    get_public_key,
    hmac_compute,
    hmac_verify,
    aes_cmac_compute,
    aes_cmac_verify,
    build_and_sign_certificate,
)
from .key_store import GlobalKeyStore, StoredKey, KeyKind
from .models import StatusCode
from .session_store import SessionStore


def _b64_decode(s: str) -> bytes:
    return base64.b64decode(s)


def _b64_encode(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _ts() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _resolve_auth(auth_token: str | None, tenant_id_from_body: str | None) -> tuple[str, str] | None:
    """通过 API Key 或 session 解析出 (tenant_id, user_id)。"""
    if not auth_token:
        return None
    if auth_token in API_KEYS:
        return API_KEYS[auth_token]
    return None


class CommandProcessor:
    def __init__(
        self,
        session_store: SessionStore,
        key_store: GlobalKeyStore,
        audit_log: AuditLog,
    ) -> None:
        self.sessions = session_store
        self.key_store = key_store
        self.audit = audit_log

    def resolve_tenant_user(self, req: dict[str, Any]) -> tuple[str, str] | None:
        auth = req.get("auth_token")
        tenant_from_body = req.get("tenant_id")
        if auth and auth in API_KEYS:
            return API_KEYS[auth]
        session_id = auth
        if session_id:
            s = self.sessions.get(session_id)
            if s:
                return s.tenant_id, s.user_id
        return None

    def _audit(self, tenant_id: str, user_id: str, session_id: str | None, command_code: str,
               request_id: str, result: str, error_code: str | None = None, object_ref: str | None = None) -> None:
        self.audit.append(
            tenant_id=tenant_id,
            user_id=user_id,
            session_id=session_id,
            command_code=command_code,
            request_id=request_id,
            result=result,
            error_code=error_code,
            object_ref=object_ref,
        )

    def _is_auditor(self, tenant_id: str, user_id: str) -> bool:
        return (tenant_id, user_id) in AUDITOR_USERS

    def process(self, req: dict[str, Any]) -> dict[str, Any]:
        request_id = req.get("request_id", "")
        command_code = req.get("command_code", "")
        payload = req.get("payload") or {}

        # Login 特殊：无需已有会话，用 payload 中的 tenant_id/user_id/pin 校验
        if command_code == "Login":
            return self._cmd_login(req, payload, request_id)

        # 其余命令需要认证
        identity = self.resolve_tenant_user(req)
        if not identity:
            self._audit("", "", None, command_code, request_id, "failure", StatusCode.UNAUTHORIZED)
            return {
                "version": req.get("version", "1.0"),
                "request_id": request_id,
                "status_code": StatusCode.UNAUTHORIZED,
                "error_code": "INVALID_CREDENTIAL",
                "payload": {},
            }
        tenant_id, user_id = identity
        session = None
        if req.get("auth_token") and req["auth_token"] not in API_KEYS:
            session = self.sessions.get(req["auth_token"])
        session_id = session.session_id if session else None

        # 按命令分发
        handlers = {
            "Logout": self._cmd_logout,
            "GetSessionInfo": self._cmd_get_session_info,
            "GenerateKey": self._cmd_generate_key,
            "GenerateKeyPair": self._cmd_generate_key_pair,
            "DeleteKey": self._cmd_delete_key,
            "GetKeyInfo": self._cmd_get_key_info,
            "ListKeys": self._cmd_list_keys,
            "Encrypt": self._cmd_encrypt,
            "Decrypt": self._cmd_decrypt,
            "Sign": self._cmd_sign,
            "Verify": self._cmd_verify,
            "Digest": self._cmd_digest,
            "WrapKey": self._cmd_wrap_key,
            "UnwrapKey": self._cmd_unwrap_key,
            "ImportKey": self._cmd_import_key,
            "MAC": self._cmd_mac,
            "VerifyMAC": self._cmd_verify_mac,
            "StoreCertificate": self._cmd_store_certificate,
            "SignCertificateRequest": self._cmd_sign_certificate_request,
            "ListCertificates": self._cmd_list_certificates,
            "GetCertificate": self._cmd_get_certificate,
            "GetAuditLog": self._cmd_get_audit_log,
        }
        handler = handlers.get(command_code)
        if not handler:
            self._audit(tenant_id, user_id, session_id, command_code, request_id, "failure", "INVALID_PARAMETER")
            return {
                "version": req.get("version", "1.0"),
                "request_id": request_id,
                "status_code": StatusCode.INVALID_PARAMETER,
                "error_code": "UNSUPPORTED_COMMAND",
                "payload": {},
            }
        try:
            resp = handler(tenant_id, user_id, session_id, payload, request_id)
            self._audit(tenant_id, user_id, session_id, command_code, request_id, "success", object_ref=resp.get("_object_ref"))
            if "_object_ref" in resp:
                del resp["_object_ref"]
            return resp
        except Exception as e:
            err = getattr(e, "code", StatusCode.INTERNAL_ERROR)
            self._audit(tenant_id, user_id, session_id, command_code, request_id, "failure", err)
            return {
                "version": req.get("version", "1.0"),
                "request_id": request_id,
                "status_code": err,
                "error_code": str(e)[:64],
                "payload": {},
            }

    def _cmd_login(self, req: dict, payload: dict, request_id: str) -> dict:
        tenant_id = payload.get("tenant_id") or ""
        user_id = payload.get("user_id") or ""
        pin = payload.get("pin_or_password") or ""
        users = TENANT_USERS.get(tenant_id, {})
        if user_id not in users or users[user_id] != pin:
            self._audit(tenant_id or "?", user_id or "?", None, "Login", request_id, "failure", StatusCode.INVALID_CREDENTIAL)
            return {
                "version": req.get("version", "1.0"),
                "request_id": request_id,
                "status_code": StatusCode.INVALID_CREDENTIAL,
                "error_code": "INVALID_CREDENTIAL",
                "payload": {},
            }
        session_id = self.sessions.create(tenant_id, user_id)
        self._audit(tenant_id, user_id, session_id, "Login", request_id, "success")
        return {
            "version": req.get("version", "1.0"),
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {
                "session_id": session_id,
                "expires_at": _ts(),
            },
        }

    def _cmd_logout(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        sid = payload.get("session_id") or (session_id if session_id else "")
        if sid:
            self.sessions.delete(sid)
        return {"version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS, "payload": {}}

    def _cmd_get_session_info(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {
                "tenant_id": tenant_id,
                "user_id": user_id,
                "partition_id": tenant_id,
                "session_id": session_id,
                "expires_at": _ts(),
            },
        }

    def _cmd_generate_key(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        algorithm = payload.get("algorithm", "AES-256-GCM")
        length = payload.get("length", 256)
        label = payload.get("label", "")
        exportable = bool(payload.get("exportable", False))
        part = self.key_store.partition(tenant_id)
        raw = generate_aes_key(length)
        key_handle, key_id = part.add_symmetric(algorithm, length, label, raw, exportable)
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {"key_handle": key_handle, "key_id": key_id},
            "_object_ref": key_id,
        }

    def _cmd_generate_key_pair(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        key_type = payload.get("key_type", "EC")
        algorithm = payload.get("algorithm", "ECDSA")
        params = payload.get("params") or {}
        label = payload.get("label", "")
        part = self.key_store.partition(tenant_id)
        if key_type.upper() == "RSA":
            bits = params.get("bits", 2048)
            public_key, private_key = generate_rsa_keypair(bits)
            algorithm = "RSA-OAEP"
        else:
            curve = params.get("curve", "P-256")
            public_key, private_key = generate_ec_keypair(curve)
        pub_handle, priv_handle, key_id, _ = part.add_key_pair(
            algorithm, label,
            public_key, private_key,
            exportable=False,
        )
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {
                "public_handle": pub_handle,
                "private_handle": priv_handle,
                "key_id": key_id,
            },
            "_object_ref": key_id,
        }

    def _cmd_delete_key(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        key_handle_or_id = payload.get("key_handle") or payload.get("key_id") or ""
        part = self.key_store.partition(tenant_id)
        if not part.delete(key_handle_or_id):
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        return {"version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS, "payload": {}, "_object_ref": key_handle_or_id}

    def _cmd_import_key(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        """注入 16 进制明文密钥。"""
        key_hex = (payload.get("key_hex") or "").strip().replace(" ", "")
        algorithm = payload.get("algorithm", "AES-256-GCM")
        label = payload.get("label", "imported")
        if not key_hex:
            e = Exception(StatusCode.INVALID_PARAMETER)
            e.code = StatusCode.INVALID_PARAMETER
            raise e
        try:
            raw = bytes.fromhex(key_hex)
        except ValueError:
            e = Exception(StatusCode.INVALID_PARAMETER)
            e.code = StatusCode.INVALID_PARAMETER
            raise e
        length = len(raw) * 8
        part = self.key_store.partition(tenant_id)
        key_handle, key_id = part.add_symmetric(algorithm, length, label, raw, exportable=False)
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {"key_handle": key_handle, "key_id": key_id},
            "_object_ref": key_id,
        }

    def _cmd_get_key_info(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        key_handle = payload.get("key_handle") or payload.get("key_id") or ""
        part = self.key_store.partition(tenant_id)
        k = part.get(key_handle)
        if not k:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {
                "algorithm": k.algorithm,
                "length": k.length,
                "label": k.label,
                "created_at": k.created_at,
                "key_id": k.key_id,
            },
        }

    def _cmd_list_keys(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        part = self.key_store.partition(tenant_id)
        entries, next_cursor = part.list_keys(
            filter_algorithm=payload.get("filter_algorithm"),
            filter_label=payload.get("filter_label"),
            max_count=payload.get("max_count", 50),
            cursor=payload.get("cursor"),
        )
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {"key_ids": entries, "next_cursor": next_cursor},
        }

    def _cmd_encrypt(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        key_handle = payload.get("key_handle", "")
        algorithm = payload.get("algorithm", "AES-256-GCM")
        iv_b64 = payload.get("iv")
        plaintext_b64 = payload.get("plaintext", "")
        aad_b64 = payload.get("aad")
        part = self.key_store.partition(tenant_id)
        k = part.get(key_handle)
        if not k:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        plaintext = _b64_decode(plaintext_b64)
        if k.kind == KeyKind.SYMMETRIC:
            raw_key = get_raw_symmetric(k)
            if algorithm in ("AES-256-GCM", "AES-128-GCM"):
                iv = _b64_decode(iv_b64) if iv_b64 else os.urandom(12)
                aad = _b64_decode(aad_b64) if aad_b64 else None
                ciphertext, tag = aes_gcm_encrypt(raw_key, iv, plaintext, aad)
                return {
                    "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
                    "payload": {"ciphertext": _b64_encode(ciphertext), "tag": _b64_encode(tag), "iv": _b64_encode(iv)},
                }
            if algorithm in ("AES-256-CBC", "AES-128-CBC"):
                iv = _b64_decode(iv_b64) if iv_b64 else os.urandom(16)
                ct = aes_cbc_encrypt(raw_key, iv, plaintext)
                return {
                    "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
                    "payload": {"ciphertext": _b64_encode(ct), "iv": _b64_encode(iv)},
                }
            if algorithm == "TDES-CBC":
                iv = _b64_decode(iv_b64) if iv_b64 else os.urandom(8)
                ct = tdes_cbc_encrypt(raw_key, iv, plaintext)
                return {
                    "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
                    "payload": {"ciphertext": _b64_encode(ct), "iv": _b64_encode(iv)},
                }
            iv = _b64_decode(iv_b64) if iv_b64 else os.urandom(12)
            aad = _b64_decode(aad_b64) if aad_b64 else None
            ciphertext, tag = aes_gcm_encrypt(raw_key, iv, plaintext, aad)
            return {
                "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
                "payload": {"ciphertext": _b64_encode(ciphertext), "tag": _b64_encode(tag), "iv": _b64_encode(iv)},
            }
        if k.kind == KeyKind.PUBLIC and "RSA" in (k.algorithm or ""):
            public_key = get_public_key(k)
            ct_b64 = rsa_oaep_encrypt(public_key, plaintext_b64)
            return {
                "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
                "payload": {"ciphertext": ct_b64},
            }
        e = Exception(StatusCode.KEY_NOT_FOUND)
        e.code = StatusCode.KEY_NOT_FOUND
        raise e

    def _cmd_decrypt(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        key_handle = payload.get("key_handle", "")
        algorithm = payload.get("algorithm", "AES-256-GCM")
        iv_b64 = payload.get("iv", "")
        ciphertext_b64 = payload.get("ciphertext", "")
        tag_b64 = payload.get("tag", "")
        aad_b64 = payload.get("aad")
        part = self.key_store.partition(tenant_id)
        k = part.get(key_handle)
        if not k:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        if k.kind == KeyKind.SYMMETRIC:
            raw_key = get_raw_symmetric(k)
            ciphertext = _b64_decode(ciphertext_b64)
            if algorithm in ("AES-256-GCM", "AES-128-GCM"):
                iv = _b64_decode(iv_b64)
                tag = _b64_decode(tag_b64)
                aad = _b64_decode(aad_b64) if aad_b64 else None
                plaintext = aes_gcm_decrypt(raw_key, iv, ciphertext, tag, aad)
            elif algorithm in ("AES-256-CBC", "AES-128-CBC"):
                iv = _b64_decode(iv_b64)
                plaintext = aes_cbc_decrypt(raw_key, iv, ciphertext)
            elif algorithm == "TDES-CBC":
                iv = _b64_decode(iv_b64)
                plaintext = tdes_cbc_decrypt(raw_key, iv, ciphertext)
            else:
                iv = _b64_decode(iv_b64)
                tag = _b64_decode(tag_b64)
                aad = _b64_decode(aad_b64) if aad_b64 else None
                plaintext = aes_gcm_decrypt(raw_key, iv, ciphertext, tag, aad)
            return {
                "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
                "payload": {"plaintext": _b64_encode(plaintext)},
            }
        if k.kind == KeyKind.PRIVATE and "RSA" in (k.algorithm or ""):
            private_key = get_private_key(k)
            pt_b64 = rsa_oaep_decrypt(private_key, ciphertext_b64)
            return {
                "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
                "payload": {"plaintext": pt_b64},
            }
        e = Exception(StatusCode.KEY_NOT_FOUND)
        e.code = StatusCode.KEY_NOT_FOUND
        raise e

    def _cmd_sign(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        key_handle = payload.get("key_handle", "")
        algorithm = payload.get("algorithm", "ECDSA")
        digest_or_data = payload.get("digest_or_data", "")
        part = self.key_store.partition(tenant_id)
        k = part.get(key_handle)
        if not k or k.kind != KeyKind.PRIVATE:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        private_key = get_private_key(k)
        if "RSA" in (k.algorithm or ""):
            sig = rsa_pss_sign(private_key, digest_or_data)
        else:
            sig = ecdsa_sign(private_key, digest_or_data, algorithm)
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {"signature": sig},
        }

    def _cmd_verify(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        key_handle = payload.get("key_handle", "")
        algorithm = payload.get("algorithm", "ECDSA")
        digest_or_data = payload.get("digest_or_data", "")
        signature_b64 = payload.get("signature", "")
        part = self.key_store.partition(tenant_id)
        k = part.get(key_handle)
        if not k:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        public_key = get_public_key(k)
        if "RSA" in (k.algorithm or ""):
            valid = rsa_pss_verify(public_key, digest_or_data, signature_b64)
        else:
            valid = ecdsa_verify(public_key, digest_or_data, signature_b64, algorithm)
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {"valid": valid},
        }

    def _cmd_digest(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        algorithm = payload.get("algorithm", "SHA-256")
        data_b64 = payload.get("data", "")
        d = crypto_digest(algorithm, data_b64)
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {"digest": d},
        }

    def _cmd_wrap_key(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        """使用 KEK 封装对称密钥，返回密文密钥 blob。"""
        key_handle = payload.get("key_handle", "")
        kek_handle = payload.get("kek_handle", "")
        part = self.key_store.partition(tenant_id)
        target = part.get(key_handle)
        kek = part.get(kek_handle)
        if not target or not kek or kek.kind != KeyKind.SYMMETRIC:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        if target.kind != KeyKind.SYMMETRIC:
            e = Exception(StatusCode.INVALID_PARAMETER)
            e.code = StatusCode.INVALID_PARAMETER
            raise e
        if not target.exportable:
            e = Exception(StatusCode.FORBIDDEN)
            e.code = StatusCode.FORBIDDEN
            raise e
        raw_target = get_raw_symmetric(target)
        raw_kek = get_raw_symmetric(kek)
        inner = {
            "algorithm": target.algorithm,
            "length": target.length,
            "label": target.label,
            "key_id": target.key_id,
            "raw": _b64_encode(raw_target),
        }
        inner_bytes = json.dumps(inner).encode("utf-8")
        iv = os.urandom(12)
        ciphertext, tag = aes_gcm_encrypt(raw_kek, iv, inner_bytes, None)
        wrapped_struct = {
            "iv": _b64_encode(iv),
            "ct": _b64_encode(ciphertext),
            "tag": _b64_encode(tag),
        }
        wrapped_blob = _b64_encode(json.dumps(wrapped_struct).encode("utf-8"))
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {"wrapped_key_blob": wrapped_blob},
            "_object_ref": target.key_id,
        }

    def _cmd_unwrap_key(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        """使用 KEK 解封密文密钥并导入当前分区。"""
        wrapped_blob = payload.get("wrapped_key_blob", "")
        kek_handle = payload.get("kek_handle", "")
        label_override = payload.get("label")
        exportable = bool(payload.get("exportable", False))
        part = self.key_store.partition(tenant_id)
        kek = part.get(kek_handle)
        if not kek or kek.kind != KeyKind.SYMMETRIC:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        raw_kek = get_raw_symmetric(kek)
        try:
            wrapped_struct = json.loads(_b64_decode(wrapped_blob).decode("utf-8"))
            iv = _b64_decode(wrapped_struct["iv"])
            ct = _b64_decode(wrapped_struct["ct"])
            tag = _b64_decode(wrapped_struct["tag"])
        except Exception as exc:
            e = Exception(f"INVALID_WRAPPED_BLOB:{exc}")
            e.code = StatusCode.INVALID_PARAMETER
            raise e
        inner_bytes = aes_gcm_decrypt(raw_kek, iv, ct, tag, None)
        inner = json.loads(inner_bytes.decode("utf-8"))
        algorithm = inner.get("algorithm", "AES-256-GCM")
        length = inner.get("length") or 256
        raw_target = _b64_decode(inner["raw"])
        label = label_override or inner.get("label", "")
        key_handle, key_id = part.add_symmetric(algorithm, length, label, raw_target, exportable)
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {"key_handle": key_handle, "key_id": key_id},
            "_object_ref": key_id,
        }

    def _cmd_mac(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        key_handle = payload.get("key_handle", "")
        algorithm = payload.get("algorithm", "HMAC-SHA256")
        data_b64 = payload.get("data", "")
        part = self.key_store.partition(tenant_id)
        k = part.get(key_handle)
        if not k or k.kind != KeyKind.SYMMETRIC:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        raw_key = get_raw_symmetric(k)
        if algorithm.upper().startswith("AES-CMAC") or algorithm == "CMAC":
            mac_b64 = aes_cmac_compute(raw_key, data_b64)
        else:
            mac_b64 = hmac_compute(raw_key, data_b64, algorithm)
        return {
            "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
            "payload": {"mac": mac_b64},
        }

    def _cmd_verify_mac(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        key_handle = payload.get("key_handle", "")
        algorithm = payload.get("algorithm", "HMAC-SHA256")
        data_b64 = payload.get("data", "")
        mac_b64 = payload.get("mac", "")
        part = self.key_store.partition(tenant_id)
        k = part.get(key_handle)
        if not k or k.kind != KeyKind.SYMMETRIC:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        raw_key = get_raw_symmetric(k)
        if algorithm.upper().startswith("AES-CMAC") or algorithm == "CMAC":
            valid = aes_cmac_verify(raw_key, data_b64, mac_b64)
        else:
            valid = hmac_verify(raw_key, data_b64, mac_b64, algorithm)
        return {
            "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
            "payload": {"valid": valid},
        }

    def _cmd_store_certificate(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        cert_b64 = payload.get("cert_blob") or payload.get("cert_b64", "")
        subject = payload.get("subject", "")
        issuer = payload.get("issuer", "")
        key_handle = payload.get("key_handle")
        if not cert_b64:
            e = Exception(StatusCode.INVALID_PARAMETER)
            e.code = StatusCode.INVALID_PARAMETER
            raise e
        cert_der = _b64_decode(cert_b64)
        part = self.key_store.partition(tenant_id)
        cert_id = part.add_certificate(cert_der, subject or "CN=unknown", issuer or "CN=unknown", key_handle)
        return {
            "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
            "payload": {"cert_id": cert_id},
            "_object_ref": cert_id,
        }

    def _cmd_sign_certificate_request(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        ca_key_handle = payload.get("ca_key_handle", "")
        subject_name = payload.get("subject_name", "CN=user")
        validity_days = int(payload.get("validity_days", 365))
        public_key_handle = payload.get("public_key_handle", "")
        part = self.key_store.partition(tenant_id)
        ca_key = part.get(ca_key_handle)
        pub_key_obj = part.get(public_key_handle)
        if not ca_key or ca_key.kind != KeyKind.PRIVATE:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        if not pub_key_obj:
            e = Exception(StatusCode.KEY_NOT_FOUND)
            e.code = StatusCode.KEY_NOT_FOUND
            raise e
        signing_private = get_private_key(ca_key)
        public_key = get_public_key(pub_key_obj)
        serial = int(time.time() * 1000) % (2**63 - 1)
        cert_der = build_and_sign_certificate(
            subject_name, "CN=CA", serial, validity_days, public_key, signing_private
        )
        cert_id = part.add_certificate(cert_der, subject_name, "CN=CA", public_key_handle)
        return {
            "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
            "payload": {"cert_id": cert_id, "cert_b64": _b64_encode(cert_der)},
            "_object_ref": cert_id,
        }

    def _cmd_list_certificates(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        part = self.key_store.partition(tenant_id)
        max_count = payload.get("max_count", 50)
        certs = part.list_certificates(max_count=max_count)
        return {
            "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
            "payload": {"certificates": certs},
        }

    def _cmd_get_certificate(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        cert_id = payload.get("cert_id", "")
        part = self.key_store.partition(tenant_id)
        cert = part.get_certificate(cert_id)
        if not cert:
            e = Exception(StatusCode.OBJECT_NOT_FOUND)
            e.code = StatusCode.OBJECT_NOT_FOUND
            raise e
        return {
            "version": "1.0", "request_id": request_id, "status_code": StatusCode.SUCCESS,
            "payload": cert,
        }

    def _cmd_get_audit_log(self, tenant_id: str, user_id: str, session_id: str | None, payload: dict, request_id: str) -> dict:
        if not self._is_auditor(tenant_id, user_id):
            return {
                "version": "1.0",
                "request_id": request_id,
                "status_code": StatusCode.FORBIDDEN,
                "error_code": "FORBIDDEN",
                "payload": {},
            }
        entries, next_cursor = self.audit.get_entries(
            tenant_id=tenant_id,
            from_time=payload.get("from_time"),
            to_time=payload.get("to_time"),
            command_filter=payload.get("command_filter"),
            max_count=payload.get("max_count", 100),
            cursor=payload.get("cursor"),
        )
        return {
            "version": "1.0",
            "request_id": request_id,
            "status_code": StatusCode.SUCCESS,
            "payload": {"entries": entries, "next_cursor": next_cursor},
        }
