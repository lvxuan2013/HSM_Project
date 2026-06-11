# 云 HSM 项目

依据 [云HSM设计方案](docs/云HSM设计方案.md) 与 [云HSM用户使用指导](docs/云HSM用户使用指导.md) 实现的云 HSM 服务端与测试。

**在线文档（GitHub Pages）**：推送至 GitHub 并启用 Pages 后，访问 `https://<你的用户名>.github.io/HSM_Project/`（仓库名以实际为准）。

## 项目结构

```
HSM_Project/
├── docs/                    # 设计文档与用户指导
│   ├── 云HSM设计方案.md
│   └── 云HSM用户使用指导.md
├── src/
│   └── hsm_server/         # 服务端代码
│       ├── __init__.py
│       ├── config.py       # 租户/用户/PIN、API Key 配置
│       ├── models.py       # 请求/响应、命令码模型
│       ├── session_store.py # 会话存储与超时
│       ├── key_store.py     # 分区密钥存储
│       ├── audit.py         # 审计日志（按租户隔离）
│       ├── crypto_service.py# AES-GCM、ECDSA、摘要
│       ├── commands.py     # 命令处理与分发
│       └── main.py         # FastAPI 入口
├── tests/
│   ├── conftest.py
│   ├── test_crypto_service.py      # 密码服务单元测试
│   └── test_commands_integration.py # API 集成测试
├── requirements.txt
├── pyproject.toml
└── README.md
```

## 环境与依赖

- Python 3.10+
- 依赖见 `requirements.txt` 或 `pyproject.toml`

安装依赖：

```bash
pip install -r requirements.txt
# 或
pip install fastapi uvicorn pydantic cryptography pytest pytest-asyncio httpx
```

## 运行服务

```bash
# 从项目根目录执行，并设置 PYTHONPATH
set PYTHONPATH=src   # Windows
export PYTHONPATH=src   # Linux/macOS

python -m uvicorn hsm_server.main:app --host 0.0.0.0 --port 8000
```

或：

```bash
cd src && python -m uvicorn hsm_server.main:app --host 0.0.0.0 --port 8000
```

服务提供：

- `POST /v1/command`：HSM 统一命令入口（JSON 请求体）
- `GET /health`：健康检查

## 运行测试

```bash
set PYTHONPATH=src
python -m pytest tests -v
```

## 演示用认证

| 方式 | 说明 |
|------|------|
| **API Key** | 请求头 `X-API-Key` 或 body 中 `auth_token`：`demo-api-key-tenant1`（租户 tenant-1 / user1）、`demo-api-key-tenant2`（租户 tenant-2）、`demo-api-key-auditor1`（租户 tenant-1 审计员） |
| **Login** | 租户 tenant-1：user1 / pin-111；auditor1 / pin-audit-1。租户 tenant-2：user2 / pin-222 |

## 命令示例（curl）

健康检查：

```bash
curl http://localhost:8000/health
```

使用 API Key 获取会话信息：

```bash
curl -X POST http://localhost:8000/v1/command \
  -H "Content-Type: application/json" \
  -H "X-API-Key: demo-api-key-tenant1" \
  -d "{\"request_id\":\"r1\",\"command_code\":\"GetSessionInfo\",\"payload\":{}}"
```

生成 AES 密钥并加密（plaintext 为 base64）：

```bash
# 1. 生成密钥
curl -s -X POST http://localhost:8000/v1/command \
  -H "Content-Type: application/json" -H "X-API-Key: demo-api-key-tenant1" \
  -d "{\"request_id\":\"r2\",\"command_code\":\"GenerateKey\",\"payload\":{\"algorithm\":\"AES-256-GCM\",\"label\":\"mykey\"}}" \
  | jq -r '.payload.key_handle'

# 2. 加密（将上一步返回的 key_handle 填入，plaintext 为 "aGVsbG8=" 即 "hello" 的 base64）
curl -X POST http://localhost:8000/v1/command \
  -H "Content-Type: application/json" -H "X-API-Key: demo-api-key-tenant1" \
  -d "{\"request_id\":\"r3\",\"command_code\":\"Encrypt\",\"payload\":{\"key_handle\":\"<KEY_HANDLE>\",\"plaintext\":\"aGVsbG8=\"}}"
```

## 已实现能力

- **会话与认证**：Login、Logout、GetSessionInfo；API Key 与 session 认证
- **密钥管理**：GenerateKey（AES）、GenerateKeyPair（EC/ECDSA）、GetKeyInfo、ListKeys、DeleteKey
- **加密解密**：Encrypt/Decrypt（AES-256-GCM）
- **签名验签**：Sign/Verify（ECDSA P-256）
- **摘要**：Digest（SHA-256/384/512 等）
- **审计**：GetAuditLog（仅审计员角色）；所有命令写入审计日志
- **多租户隔离**：按 tenant_id 分区存储密钥；审计按租户隔离

生产环境需替换 `config.py` 中的静态配置为外部存储、启用 TLS，并扩展算法与命令集（参见设计文档）。
