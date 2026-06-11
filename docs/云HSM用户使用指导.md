---
layout: default
title: 云 HSM 用户使用指导
permalink: /user-guide.html
---

# 云 HSM 用户使用指导

本文档面向**使用云 HSM 服务的应用开发者与运维人员**，说明如何连接、认证、管理密钥、执行加解密与签名、管理证书以及查询审计日志。架构与协议细节见 [云HSM设计方案](云HSM设计方案.md)。

---

## 目录

- [一、产品简介与能力](#一产品简介与能力)
- [二、使用前准备](#二使用前准备)
- [三、连接与认证](#三连接与认证)
- [四、密钥管理](#四密钥管理)
- [五、加密与解密](#五加密与解密)
- [六、签名与验签](#六签名与验签)
- [七、摘要与 MAC](#七摘要与-mac)
- [八、证书管理](#八证书管理)
- [九、审计日志](#九审计日志)
- [十、错误处理与安全建议](#十错误处理与安全建议)
- [附录 A：命令与算法速查](#附录-a命令与算法速查)

---

## 一、产品简介与能力

### 1.1 云 HSM 是什么

云 HSM 是以**服务形式**提供的密钥与密码运算能力：您的应用通过**网络**访问，在**租户隔离**的环境下完成密钥生成、存储、加解密、签名等操作，密钥材料无需离开 HSM 安全边界即可被使用。

### 1.2 您能做什么

| 能力 | 说明 |
|------|------|
| **密钥管理** | 在 HSM 内生成对称/非对称密钥，或导入已有密钥（明文/密文）；按需封装导出（Wrap）或解封导入（Unwrap） |
| **加密与解密** | 使用分区内密钥进行对称加密（如 AES-GCM）或非对称加密（如 RSA-OAEP） |
| **签名与验签** | 使用私钥签名、使用公钥验签（如 ECDSA、RSA-PSS、国密 SM2、可选 PQC） |
| **摘要与 MAC** | 计算哈希摘要（如 SHA-256、SM3）、HMAC 或 GMAC |
| **证书管理** | 存储证书、用 CA 私钥签发证书、验证证书与链（可选 CRL/OCSP） |
| **审计** | 具备审计员权限时，可查询或导出本租户的审计日志 |

### 1.3 多租户与隔离

- 每个**租户**拥有独立的逻辑分区，分区内的密钥、证书、会话互不可见。
- 您仅能访问**本租户**的密钥与审计数据；所有操作都会按租户记录在审计日志中。

---

## 二、使用前准备

### 2.1 获取访问信息

使用前需向云 HSM 运营方或管理员获取：

| 项 | 说明 |
|----|------|
| **服务端点** | 云 HSM 的 API 地址（如 `https://hsm.example.com/v1`） |
| **租户 ID** | 您的租户唯一标识 |
| **认证方式** | API Key、OAuth2 客户端信息，或分区用户名/PIN（用于 Login 命令） |
| **协议与端口** | 通常为 HTTPS（TLS 1.2+）；若提供二进制协议，需确认端口与报文格式 |

### 2.2 网络与客户端要求

- **传输**：仅通过 **TLS 1.2 及以上** 连接，请勿在明文或弱 TLS 环境下传输。
- **客户端**：需能够构造设计文档中约定的请求格式（JSON 或二进制 TLV），并携带认证信息（如 API Key 在请求头、session_id 在 payload）。
- **防火墙**：确保客户端可访问云 HSM 服务端点及端口。

### 2.3 角色与权限

租户内通常存在多种角色，不同角色可执行的命令不同：

| 角色（示例） | 典型权限 |
|--------------|----------|
| 租户管理员 | 会话与 PIN 管理、策略配置、审计策略 |
| 密钥操作员 | 密钥生成/导入/删除、加解密、签名、证书存储与签发 |
| 审计员 | 查询与导出审计日志（只读） |
| 普通应用 | 使用已有密钥进行加解密、签名、摘要等，不能删除密钥或查审计 |

具体权限以实际产品配置为准；无权限时接口将返回 `FORBIDDEN` 等错误。

---

## 三、连接与认证

### 3.1 认证方式概览

云 HSM 支持以下一种或多种认证方式（以产品实际支持为准）：

1. **API Key**：在请求头或 payload 中携带 API Key，服务端校验后绑定租户/用户。
2. **OAuth2 / OIDC**：先通过身份提供商获取 Access Token，请求时在 Header 中携带 `Authorization: Bearer <token>`。
3. **Login 命令**：首次连接时发送 Login 命令，提交租户 ID、用户名、PIN/密码；校验通过后获得 **session_id**（或等价 token），后续请求携带该 session_id。

### 3.2 使用 Login 建立会话（典型流程）

1. 与云 HSM 建立 TLS 连接。
2. 发送 **Login** 请求，payload 中至少包含：
   - `tenant_id`：您的租户 ID  
   - `user_id`：用户名  
   - `pin_or_password`：分区 PIN 或密码（仅在加密通道内传输）
3. 若成功，响应中返回 `session_id` 与 `expires_at`（会话过期时间）。
4. 后续所有命令在请求中携带该 `session_id`（或由连接隐式绑定），直至 Logout 或会话超时。

**注意**：PIN/密码不要写入日志或前端代码；会话过期后需重新 Login。

### 3.3 登出与会话超时

- **Logout**：主动调用 Logout 命令并传入当前 `session_id`，会话立即失效。
- **超时**：服务端会配置空闲超时与绝对超时；超时后 session_id 失效，需重新 Login。若产品支持“续期”或心跳，可在超时前调用以延长会话。

---

## 四、密钥管理

### 4.1 生成密钥

- **对称密钥**：调用 **GenerateKey**，指定 `algorithm`（如 `AES-256-GCM`）、`length`、`label`（便于识别）、是否 `exportable` 等，返回 `key_handle` 与 `key_id`，后续 Encrypt/Decrypt 使用该句柄。
- **非对称密钥对**：调用 **GenerateKeyPair**，指定 `key_type`（如 `RSA`、`EC`、`SM2`）、`algorithm`、参数（如 RSA 模长 2048、EC 曲线 P-256），返回 `public_handle`、`private_handle` 与 `key_id`；公钥可导出，私钥通常不可明文导出。

生成后密钥保存在**当前租户分区**内，仅本租户可访问。

### 4.2 导入密钥

- **密文导入**：若密钥已由其他 HSM 或 KEK 封装，使用 **UnwrapKey**，传入 `wrapped_key_blob`、`kek_handle`（本分区内用于解封的密钥）、以及导入后的 `label`、`attributes`，得到新的 `key_handle`。
- **明文导入**：若产品允许且您具备权限，可使用 **ImportKey** 传入明文密钥材料；否则需先在其他端用 KEK 封装后再 UnwrapKey。

导入后同样仅在本分区内可用。

### 4.3 使用密钥

- 加解密、签名验签、MAC 等命令均通过 **key_handle** 或 **key_id** 指定密钥，无需接触密钥明文。
- 可通过 **GetKeyInfo** 查询密钥属性（算法、长度、创建时间、标签等），不返回密钥材料。
- 通过 **ListKeys** 按算法、标签等条件列举本分区密钥，用于管理或选择要使用的密钥。

### 4.4 密钥导出（受控）

- 默认情况下私钥与敏感对称密钥**不可明文导出**。
- 若需迁移密钥，使用 **WrapKey**：指定待导出的 `key_handle`、用于封装的 `kek_handle`（密钥加密密钥）、封装算法，获得 `wrapped_key_blob`；该 blob 可在另一分区或 HSM 上通过 **UnwrapKey** 还原。KEK 需妥善保管。

### 4.5 删除密钥

- 调用 **DeleteKey**，传入 `key_handle` 或 `key_id`。删除后该密钥不可再用于任何运算；是否支持软删除或归档以产品说明为准。

### 4.6 密钥管理方案选择

| 场景 | 建议 |
|------|------|
| 新业务、密钥仅在 HSM 内使用 | 使用 GenerateKey/GenerateKeyPair，不设置 exportable，仅通过 key_handle 调用 Encrypt/Sign 等 |
| 从外部或另一 HSM 迁入密钥 | 使用 UnwrapKey，先在本分区准备 KEK，再导入 wrapped blob |
| 密钥轮换 | 生成新密钥后，用新密钥做新数据加密/签名；旧密钥仅保留解密/验签至数据迁移完成再删除 |
| 从口令派生密钥 | 使用 DeriveKey，指定 KDF（如 PBKDF2、HKDF）及 salt、info、长度等 |

---

## 五、加密与解密

### 5.1 对称加密（以 AES-GCM 为例）

1. 使用分区内已有的 AES 密钥（key_handle），或先 GenerateKey 生成。
2. 调用 **Encrypt**：
   - `key_handle`：上述密钥  
   - `algorithm`：如 `AES-256-GCM`  
   - `iv` / `nonce`：建议 12 字节随机数（GCM 常用）  
   - `plaintext`：明文  
   - `aad`：可选附加认证数据  
3. 响应返回 `ciphertext` 与 `tag`（认证标签）；解密时需同时提供 ciphertext 与 tag。
4. 调用 **Decrypt**：传入相同 `key_handle`、`iv`、`ciphertext`、`tag`、`aad`，得到明文。

**注意**：同一密钥下 IV/nonce 不可重复使用；否则会破坏 GCM 安全性。

### 5.2 非对称加密（以 RSA-OAEP 为例）

- **加密**：使用对方**公钥**（或公钥对应的 key_handle），调用 Encrypt，`algorithm` 为 `RSA-OAEP`，明文长度受 RSA 模长限制（需留出 OAEP 填充空间）。
- **解密**：使用本分区内**私钥**的 key_handle，调用 Decrypt，传入密文得到明文。

大文件通常采用“混合加密”：用对称密钥加密数据，用 RSA/EC 或 PQC KEM 加密该对称密钥。

### 5.3 可选算法速查

- **对称**：AES-128/256-CBC、AES-128/256-GCM、AES-128/256-CTR、AES-XTS；TDES-CBC（遗留）；国密 SM4-CBC/GCM/CTR 等。
- **非对称**：RSA、RSA-OAEP、ECDH+对称、国密 SM2、可选 PQC ML-KEM 等。

具体以产品支持的 `algorithm` 列表为准。

---

## 六、签名与验签

### 6.1 典型流程

1. **签名**：对数据或数据的摘要，使用**私钥** key_handle 调用 **Sign**，指定 `algorithm`（如 `ECDSA`、`RSA-PSS`、`SM2`），得到 `signature`。
2. **验签**：使用**公钥** key_handle（或证书对应公钥），调用 **Verify**，传入相同数据/摘要与 `signature`，返回是否 `valid`。

部分算法要求先对原文做摘要再签名（如 RSA-PSS 常配合 SHA-256），需按产品文档传入 `digest` 或原始数据。

### 6.2 算法选择

| 算法 | 典型用途 |
|------|----------|
| ECDSA (P-256/P-384) | 通用签名，证书与 TLS |
| RSA-PSS | 兼容传统 PKI、高安全需求 |
| SM2 | 国密合规场景 |
| Ed25519 | 短签名、高性能场景 |
| ML-DSA / FALCON（若支持） | 后量子签名 |

---

## 七、摘要与 MAC

### 7.1 摘要（Digest）

- 调用 **Digest**，传入 `algorithm`（如 `SHA-256`、`SM3`）与 `data`，返回 `digest`。
- 用于完整性校验或作为签名输入；大文件可分段计算或遵守产品对单次数据长度限制。

### 7.2 MAC 与验 MAC

- **MAC**：调用 **MAC**，传入 `key_handle`（对称密钥）、`algorithm`（如 `HMAC-SHA256`）、`data`，得到 `mac`。
- **VerifyMAC**：调用 **VerifyMAC**，传入相同 key_handle、algorithm、data 与 mac，返回是否有效。

---

## 八、证书管理

### 8.1 存储与读取证书

- **StoreCertificate**：将 X.509 证书（DER 或 PEM）存入分区，可关联到已有密钥的 `key_handle`，便于后续按证书找私钥签名。
- **GetCertificate**：按 cert_handle 或 cert_id 读取证书内容（公钥证书可导出）。
- **GetCertificateInfo**：解析证书主题、颁发者、有效期、扩展项等，不校验签名。

### 8.2 签发证书（内部 CA）

- 若分区内存在 CA 私钥，可使用 **SignCertificateRequest**：传入 `ca_key_handle`、客户端的 CSR（cert_blob）、有效期与扩展项，返回签发后的证书。

### 8.3 验证证书

- **VerifyCertificate**：传入证书（及可选证书链），可选传入 CRL 或由服务端配置 OCSP，返回是否有效及失败原因（如过期、链不完整、已吊销等）。

---

## 九、审计日志

### 9.1 谁可以查审计

仅具备**审计员**（或等效）权限的角色可查询、导出本租户的审计日志；普通密钥操作员通常无此权限。

### 9.2 查询审计日志

- 调用 **GetAuditLog**，传入时间范围（`from_time`、`to_time`）、可选命令类型过滤（`command_filter`）、分页参数（`max_count`、`cursor`）。
- 返回审计条目列表（时间、用户、命令码、请求 ID、结果、涉及对象引用等），以及 `next_cursor` 用于继续分页。

### 9.3 导出与策略

- **ExportAuditLog**（若支持）：在权限允许下导出指定时间段的审计日志，导出行为本身可能被记录。
- **GetAuditLogPolicy**：查看当前审计日志保留期、归档策略等。
- **SetAuditLogPolicy**（若支持）：仅管理员可配置保留期等策略。

审计日志**按租户隔离**，不可篡改；用于合规与安全事件取证。

---

## 十、错误处理与安全建议

### 10.1 常见错误码

| 错误码类型 | 示例 | 处理建议 |
|------------|------|----------|
| 鉴权/权限 | UNAUTHORIZED, FORBIDDEN, SESSION_EXPIRED, INVALID_CREDENTIAL | 检查 API Key/Token/session_id 是否有效、是否具备该命令权限；过期则重新 Login |
| 资源 | KEY_NOT_FOUND, OBJECT_NOT_FOUND, QUOTA_EXCEEDED | 确认 key_handle/key_id 存在且属本分区；超配额则联系管理员或稍后重试 |
| 参数 | INVALID_PARAMETER, UNSUPPORTED_ALGORITHM | 核对请求参数与产品支持的算法列表 |
| 系统 | INTERNAL_ERROR, SERVICE_UNAVAILABLE | 重试或联系运营方 |

响应中通常包含 `status_code` 与可选 `error_code`，便于客户端统一分支处理。

### 10.2 安全建议

- **传输**：始终使用 TLS 1.2+，不要禁用证书校验。
- **凭证**：API Key、PIN、密码不要硬编码或写入日志；使用环境变量或安全配置中心。
- **会话**：用完及时 Logout；关注会话超时，实现自动重连与重新 Login。
- **密钥**：尽量在 HSM 内生成并使用，避免明文导出；必须迁移时仅使用 WrapKey/UnwrapKey，并保护好 KEK。
- **审计**：敏感操作（如密钥删除、审计导出）会留痕，请按合规要求使用。

---

## 附录 A：命令与算法速查

### A.1 常用命令一览

| 分类 | 命令名 | 用途 |
|------|--------|------|
| 会话 | Login, Logout, ChangePIN, GetSessionInfo | 建立/销毁会话、改 PIN、查会话信息 |
| 密钥 | GenerateKey, GenerateKeyPair, ImportKey, DeleteKey, GetKeyInfo, WrapKey, UnwrapKey, DeriveKey, ListKeys | 生成/导入/删除/查询/封装/解封/派生/列举密钥 |
| 加密 | Encrypt, Decrypt | 加解密 |
| 签名 | Sign, Verify | 签名与验签 |
| 摘要与 MAC | Digest, MAC, VerifyMAC | 摘要、MAC 计算与校验 |
| 对象 | ListObjects, FindObjects, GetAttribute | 按条件查对象及属性 |
| 证书 | StoreCertificate, GetCertificate, DeleteCertificate, ListCertificates, SignCertificateRequest, VerifyCertificate, GetCertificateInfo | 证书存取、签发、验证 |
| 审计 | GetAuditLog, ExportAuditLog, GetAuditLogPolicy, SetAuditLogPolicy | 查询/导出审计、策略配置 |

### A.2 对称算法（用户可选）

AES-128/256-CBC、AES-128/256-GCM、AES-128/256-CTR、AES-XTS；TDES-CBC（遗留）；SM4-CBC/GCM/CTR；ChaCha20-Poly1305 等（以产品支持为准）。

### A.3 非对称与签名算法（用户可选）

RSA、RSA-OAEP、RSA-PSS；ECDSA、ECDH；Ed25519、X25519；SM2；可选 ML-KEM、ML-DSA 等 PQC（以产品支持为准）。

### A.4 摘要与 MAC（用户可选）

SHA-256、SHA-384、SHA-512、SM3；HMAC-SHA256、HMAC-SHA384、HMAC-SM3；AES-GMAC、SM4-GMAC 等。

---

*本文档依据《云 HSM 设计方案》编写，若产品实现与设计有差异，以实际产品文档与接口为准。*
