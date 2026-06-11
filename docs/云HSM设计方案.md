---
layout: default
title: 云 HSM 设计方案
permalink: /design.html
---

# 云 HSM 设计方案

## 目录

- [一、概述与目标](#一概述与目标)
- [二、系统架构](#二系统架构)
- [三、多用户隔离设计](#三多用户隔离设计)
- [四、HSM 命令协议设计](#四hsm-命令协议设计)
- [五、命令与算法规范详述](#五命令与算法规范详述)
- [六、安全假设与威胁缓解](#六安全假设与威胁缓解)
- [七、可选扩展](#七可选扩展)
- [术语表](#术语表)

---

## 一、概述与目标

### 1.1 云 HSM 定位

云 HSM（Hardware Security Module，硬件安全模块）在本方案中指以服务形式提供的**密钥与密码运算能力**，供多租户/多用户通过网络访问。核心能力包括：

- **密钥全生命周期管理**：在安全边界内生成、存储、导入、导出（受控）、删除密钥
- **加密与解密**：对称/非对称加解密，支持常见算法（如 TDES、AES、RSA、ECC、国密 SM2/SM4，及可选 PQC）
- **签名与验签**：数字签名生成与验证，用于身份与完整性保障
- **摘要与 MAC**：哈希、HMAC 等，用于完整性校验与密钥派生

上述能力均在**多用户共享的云基础设施**上提供，通过**多用户隔离**与**统一命令协议**保证安全与可互操作。

### 1.2 设计目标

| 目标 | 说明 |
|------|------|
| **多用户访问** | 多租户/多用户可同时连接并使用同一云 HSM 服务，互不阻塞 |
| **多用户隔离** | 租户间密钥、会话、审计数据严格隔离，禁止跨租户越权访问 |
| **可审计** | 所有 HSM 命令与结果可追溯，审计日志按租户隔离且不可篡改 |
| **可扩展** | 架构支持水平扩展与多地域部署，协议支持版本与命令扩展 |
| **协议可互操作** | 命令与数据模型可对齐 PKCS#11、KMIP 等标准，便于生态集成 |

本文档仅描述架构与协议层面的设计，不涉及具体实现代码。

---

## 二、系统架构

### 2.1 整体架构

云 HSM 由接入层、鉴权与协议解析、隔离执行层、密码服务与密钥存储四部分组成，请求自客户端经网关进入，经鉴权与协议解析后，在隔离执行层按租户路由，最终由密码服务执行具体 HSM 操作。

```mermaid
flowchart LR
  Client[客户端] --> Gateway[接入网关]
  Gateway --> Auth[鉴权与协议解析]
  Auth --> IsolatedExec[隔离执行层]
  IsolatedExec --> Crypto[密码服务与密钥存储]
```

```mermaid
flowchart TB
  subgraph client [客户端]
    App[应用]
  end
  subgraph cloud [云 HSM 服务]
    Gateway[接入层]
    Auth[鉴权与协议解析]
    IsolatedExec[隔离执行层]
    Crypto[密码服务与密钥存储]
  end
  App -->|"HSM 命令协议 over TLS"| Gateway
  Gateway --> Auth
  Auth --> IsolatedExec
  IsolatedExec --> Crypto
```

### 2.2 核心组件

| 组件 | 职责 |
|------|------|
| **接入层** | 提供 TLS 终止、连接管理、限流与防滥用；可选 mTLS 或证书校验 |
| **鉴权与协议解析** | 校验身份（API Key / OAuth2 / 登录态）、解析 HSM 命令协议、绑定请求与租户/用户 |
| **隔离执行层** | 按租户/用户将会话与命令路由到对应逻辑分区（Partition/Slot），执行配额与权限检查 |
| **密码服务与密钥存储** | 实际执行密钥生成、加解密、签名等操作；密钥存储可抽象为软件密钥库或对接物理 HSM，由具体实现决定 |

密码服务与密钥存储在本方案中为**抽象层**：可先采用软件密钥库与标准算法实现，后续再对接物理 HSM 或专用密码卡，协议与上层隔离设计保持不变。

### 2.3 部署形态

- **单实例多租户**：一套服务实例服务所有租户，依赖逻辑分区与命名空间实现隔离；成本低，需严格保证隔离与配额。
- **多实例（按租户/区域）**：关键或大租户独占实例或集群，隔离性更强，便于满足合规与性能 SLA。

两种形态可并存：普通租户走共享实例，特定租户走专属实例，由接入层或管控面根据租户配置路由。

---

## 三、多用户隔离设计

### 3.1 隔离维度

#### 3.1.1 身份隔离

- 所有请求必须携带可解析的**租户 ID** 与**用户/角色**信息（来自登录态、API Key 或 mTLS 证书）。
- 租户 ID 与用户标识在整条调用链中透传，用于访问控制、审计与配额统计；任何 HSM 操作均归属到某一租户与用户。

#### 3.1.2 密钥隔离

- 密钥按**租户**（及可选按**用户**）命名空间存储；密钥 ID、别名在租户内唯一，跨租户不可见、不可访问。
- 所有密钥操作（生成、导入、使用、删除）均在当前请求的租户上下文中执行，禁止通过修改参数访问其他租户的密钥。

#### 3.1.3 分区/槽位（Partition / Slot）

- 借鉴传统 HSM 的 Partition/Slot 概念：每个租户对应一个**逻辑分区**，分区内包含该租户的密钥与可选的 PIN/策略。
- 会话建立时绑定到某一分区；后续命令仅能访问该分区内的对象，实现天然的密钥与对象隔离。

#### 3.1.4 会话隔离

- 会话与租户、用户（及分区）绑定；会话 ID 或连接级会话在服务端与租户上下文关联。
- 会话数量、超时时间、单会话并发等可按租户配置配额，防止单租户占满资源。

### 3.2 访问控制

- **基于角色（RBAC）**：在租户内定义角色，例如租户管理员、密钥操作员、审计员、普通应用等；不同角色对应不同命令与对象权限。
- **命令级权限矩阵**：明确每类 HSM 命令（如 GenerateKey、DeleteKey、GetAuditLog）可由哪些角色执行；敏感操作（如密钥导出、审计日志读取）仅限特定角色。
- **可选**：密钥级策略或标签，进一步限制某把密钥仅可被某角色或某应用使用。

### 3.3 日志与审计

云 HSM 需具备完整的**审计日志**与可选的**运行日志**，满足多租户隔离、合规与取证要求。

#### 3.3.1 审计日志

- **记录范围**：所有 HSM 命令的调用及结果（成功/失败、错误码）均按**租户**写入审计日志；敏感数据（PIN、密钥明文、证书私钥等）仅记录是否存在或哈希/脱敏，不以明文写入。
- **必选字段**（每条审计记录建议包含）：

| 字段 | 说明 |
|------|------|
| timestamp | 操作发生时间（UTC，精度至少到秒，建议毫秒） |
| tenant_id | 租户 ID |
| user_id / role | 用户标识或角色 |
| session_id | 会话 ID（若有） |
| command_code | 命令码 |
| request_id | 客户端请求 ID，便于与业务侧对账 |
| result | 成功/失败；失败时可带 error_code |
| object_ref | 涉及对象（如 key_id、cert_id），不暴露敏感属性 |
| client_ip / connection_id | 客户端 IP 或连接标识（可选但推荐） |
| partition_id | 分区 ID（可选，便于按分区检索） |

- **按租户隔离**：审计日志在存储与查询时严格按 tenant_id 隔离；租户 A 仅能查询本租户的审计记录，不能访问租户 B 的日志。
- **保留策略**：可配置最短保留期（如 90 天、1 年）与归档策略；过期日志可归档到冷存储或按合规要求删除，策略按租户或全局配置。

#### 3.3.2 运行日志（可选）

- **用途**：服务端运行状态、连接建立/断开、限流/配额事件、系统错误、性能指标等，用于运维排障与监控，不替代审计日志。
- **与审计的关系**：运行日志可包含连接级、请求级统计与错误信息；涉及安全与合规的“谁在何时执行了何命令”仅写入审计日志，运行日志中不记录密钥材料或完整命令参数。
- **多租户**：运行日志若包含 tenant_id，需同样按租户做访问控制，避免跨租户泄露。

#### 3.3.3 日志完整性与防篡改

- **完整性**：审计日志建议采用**追加写**且不支持租户或普通角色删除/修改；可选措施包括：每条或每批日志计算哈希并写入下一条，形成哈希链；或定期对日志做数字签名/密封，便于事后校验未被篡改。
- **存储分离**：审计日志存储与业务密钥、证书存储分离（不同库/桶/卷），降低单点被攻破后同时篡改密钥与审计的风险。
- **访问与导出**：仅**审计员**角色及合规授权的运维可读取/导出审计日志；导出行为本身可记入审计，便于追溯谁在何时导出了哪段时间的日志。

#### 3.3.4 审计与合规

- **合规**：审计日志内容与保留策略需满足行业或地区要求（如等保、PCI DSS、GDPR 等）；方案中可声明“审计日志满足可追溯、不可篡改、按租户隔离”等原则，具体合规等级由实现与认证决定。
- **取证**：在安全事件调查时，可基于 request_id、时间范围、tenant_id、command_code 等检索审计记录，还原操作序列与结果，且日志未被删除或篡改。

#### 3.3.5 审计相关命令与接口

- **GetAuditLog**（命令码见 4.5、5.1）：授权角色（如审计员）按租户查询审计日志；参数可包括 from_time、to_time、command_code 过滤、max_count、cursor，返回条目列表及可选 next_cursor 以分页。
- **可选**：**ExportAuditLog**（仅审计员）、**GetAuditLogPolicy** / **SetAuditLogPolicy**（保留期、归档策略等），具体命令码可在协议规范中补充。

### 3.4 资源与性能隔离（可选）

- 按租户限制：QPS、并发连接数、会话数、密钥数量、单请求超时等。
- 超限请求可拒绝并返回明确错误码，避免单租户影响其他租户的可用性与性能。

---

## 四、HSM 命令协议设计

### 4.1 协议形态与选型

本方案定义与实现无关的**抽象消息结构**；具体可采用两种形态之一或同时支持：

| 形态 | 优点 | 适用场景 |
|------|------|----------|
| **二进制 + TLV** | 高性能、带宽占用小、解析快 | 生产环境、高 QPS、对延迟敏感 |
| **JSON over HTTPS** | 易调试、易与 REST/OpenAPI 生态集成、人类可读 | 管理端、运维工具、快速对接 |

两种形态应映射到同一套**命令码、错误码与语义**，便于客户端与网关统一处理；实现时可在同一端口根据 Content-Type 或首字节区分，或分端口提供。

### 4.2 通信与安全

- **传输层**：仅使用 TLS 1.2 及以上；禁用不安全的协议与套件。
- **认证方式**（可多选并存）：
  - API Key：在请求头或 payload 中携带，服务端校验后绑定租户/用户；
  - OAuth2 / OIDC：通过 Token 获取租户与用户身份；
  - 预共享凭证 + Login 命令：首次发送 Login（如租户 + 用户名 + PIN/密码），服务端校验后返回会话凭证（如 session_id 或 token），后续请求携带该凭证。
- 敏感参数（如 PIN、密钥材料）仅在加密通道内传输，且不在审计日志中以明文记录。

### 4.3 消息结构

#### 4.3.1 请求

| 字段 | 说明 |
|------|------|
| version | 协议版本号，用于兼容与路由 |
| request_id | 客户端生成的请求唯一标识，用于关联响应与审计 |
| tenant_id | 租户 ID（可由服务端从 token 推导，但可显式携带以校验） |
| user_id / role | 用户或角色（可选，由鉴权结果填充） |
| auth_token / session_id | 登录后获得的会话凭证或 API Key |
| command_code | 命令码（见 4.5 与第五章详述） |
| payload | 命令相关参数（JSON 对象或 TLV 编码） |

#### 4.3.2 响应

| 字段 | 说明 |
|------|------|
| version | 与请求一致 |
| request_id | 与请求一致，便于对账 |
| status_code | 全局状态码（成功/通用错误） |
| error_code | 细粒度错误码（可选） |
| payload | 返回数据（如密钥句柄、密文、签名等） |

版本号、错误码需在协议附录或单独文档中统一定义；payload 的编码方式（JSON 字段名或 TLV Tag）需与所选协议形态一致。

### 4.4 会话与生命周期

- **Login**：客户端提交租户、用户、凭证（如 PIN/密码）；服务端校验通过后创建会话并绑定分区，返回 session_id 或等价 token。
- **Logout**：客户端显式登出或服务端在会话超时后回收；登出后 session_id 失效。
- **会话超时与续期**：会话具备空闲超时与绝对超时；可选提供 RenewSession 或“心跳”以延长空闲超时。
- 单会话内可连续发送多条命令；命令中携带 session_id 或由连接上下文隐式绑定会话。

### 4.5 命令集分类

建议命令集按功能分组如下，具体子命令与参数可在协议规范中细化。

| 分类 | 命令 | 说明 |
|------|------|------|
| **会话与认证** | Login, Logout, ChangePIN, GetSessionInfo | 建立/销毁会话、修改 PIN、查询会话信息 |
| **密钥管理** | GenerateKey, ImportKey, DeleteKey, GetKeyInfo, WrapKey, UnwrapKey | 生成/导入/删除密钥、查询属性、封装/解封（受控导出） |
| **加密运算** | Encrypt, Decrypt, Sign, Verify | 对称/非对称加解密与签名验签 |
| **摘要与 MAC** | Digest, MAC | 哈希、HMAC 等 |
| **对象与存储** | ListObjects, FindObjects, GetAttribute | 按条件列举或查询对象属性（可与密钥管理合并） |
| **管理/审计** | GetAuditLog, SetPolicy | 查询审计日志（仅授权角色）、设置租户内策略 |

命令码建议采用短整型或枚举，便于二进制与 JSON 统一；与 PKCS#11、KMIP 的对应关系可在“可选扩展”或单独映射表中说明。

### 4.6 错误码与状态

建议定义全局状态码与细粒度错误码，例如：

| 类型 | 示例 |
|------|------|
| 成功 | SUCCESS |
| 鉴权/权限 | UNAUTHORIZED, FORBIDDEN, SESSION_EXPIRED, INVALID_CREDENTIAL |
| 资源 | KEY_NOT_FOUND, OBJECT_NOT_FOUND, QUOTA_EXCEEDED |
| 参数 | INVALID_PARAMETER, UNSUPPORTED_ALGORITHM |
| 系统 | INTERNAL_ERROR, SERVICE_UNAVAILABLE |

客户端可根据 status_code 与 error_code 做统一错误处理与重试策略。

---

## 五、命令与算法规范详述

本节在第四章协议框架基础上，给出**具体命令定义**、**密钥管理方案**、**支持的算法**（对称、非对称、摘要、MAC、密钥派生）及**证书管理**，并索引 ANSI、NIST、ISO、GM/T 等常用标准。

### 5.1 密钥管理命令与常用方案

#### 5.1.1 命令码与语义

| 命令码（建议） | 命令名 | 说明 | 典型参数 | 典型响应 |
|----------------|--------|------|----------|----------|
| 0x0101 | Login | 建立会话，绑定分区 | tenant_id, user_id, pin_or_password, role | session_id, expires_at |
| 0x0102 | Logout | 销毁当前会话 | session_id | — |
| 0x0103 | ChangePIN | 修改分区 PIN/密码 | old_pin, new_pin | — |
| 0x0104 | GetSessionInfo | 查询会话与分区信息 | session_id | tenant_id, user_id, partition_id, expires_at |
| 0x0201 | GenerateKey | 在分区内生成密钥 | key_type, algorithm, length, label, exportable, attributes | key_handle, key_id |
| 0x0202 | GenerateKeyPair | 生成非对称密钥对 | key_type, algorithm, params, label, attributes | public_handle, private_handle, key_id |
| 0x0203 | ImportKey | 导入密钥（密文或受控明文） | key_type, algorithm, wrapped_key_or_plain, kek_handle, label, attributes | key_handle, key_id |
| 0x0204 | DeleteKey | 删除密钥（可软删/归档） | key_handle_or_id | — |
| 0x0205 | GetKeyInfo | 查询密钥属性（不含敏感材料） | key_handle_or_id | algorithm, length, label, created_at, attributes |
| 0x0206 | WrapKey | 使用 KEK 封装密钥导出 | key_handle, kek_handle, wrap_algorithm | wrapped_key_blob |
| 0x0207 | UnwrapKey | 解封并导入密钥 | wrapped_key_blob, kek_handle, key_type, attributes, label | key_handle, key_id |
| 0x0208 | DeriveKey | 密钥派生（KDF） | base_key_handle, kdf_algorithm, salt, info, length, derived_attributes | key_handle, key_id |
| 0x0209 | ListKeys | 列举分区内密钥（可过滤） | filter_algorithm, filter_label, max_count, cursor | key_ids[], next_cursor |
| 0x020A | ArchiveKey / RestoreKey | 归档/恢复密钥（可选） | key_handle / archive_id | archive_id / key_handle |
| 0x0301 | Encrypt | 对称/非对称加密 | key_handle, algorithm, mode, iv, plaintext, aad | ciphertext, tag |
| 0x0302 | Decrypt | 对称/非对称解密 | key_handle, algorithm, mode, iv, ciphertext, tag, aad | plaintext |
| 0x0303 | Sign | 数字签名 | key_handle, algorithm, digest_or_data, options | signature |
| 0x0304 | Verify | 验证签名 | key_handle, algorithm, digest_or_data, signature | valid |
| 0x0305 | Digest | 计算摘要 | algorithm, data | digest |
| 0x0306 | MAC | 计算 MAC（如 HMAC、GMAC） | key_handle, algorithm, data | mac |
| 0x0307 | VerifyMAC | 验证 MAC | key_handle, algorithm, data, mac | valid |
| 0x0401 | ListObjects / FindObjects | 按属性查找对象 | template_attributes, max_count, cursor | object_handles[], next_cursor |
| 0x0402 | GetAttribute | 获取对象属性（可读） | object_handle, attribute_ids | attributes |
| 0x0501 | GetAuditLog | 查询审计日志（需审计员等权限） | from_time, to_time, command_filter, max_count, cursor | entries[], next_cursor |
| 0x0502 | ExportAuditLog | 导出审计日志（需权限，可记入审计） | from_time, to_time, format, max_count | export_url 或 blob |
| 0x0503 | GetAuditLogPolicy | 查询审计日志策略（保留期等） | — | retention_days, archive_policy, integrity_option |
| 0x0504 | SetAuditLogPolicy | 设置审计日志策略（仅管理员，可选） | retention_days, archive_policy | — |
| 0x0505 | SetPolicy | 设置租户/分区策略（可选） | policy_key, policy_value | — |

以上命令码为示例，实现时可按 16 位整数或字符串枚举统一约定；payload 中 algorithm、key_type、mode 等需与 5.2、5.3 节算法标识一致。

#### 5.1.2 常用密钥管理方案

| 方案 | 说明 | 涉及命令 |
|------|------|----------|
| **内部生成持久化** | 在 HSM 内生成密钥并仅以句柄/ID 使用，私钥不出域 | GenerateKey / GenerateKeyPair，Encrypt/Decrypt/Sign/Verify |
| **外部生成导入** | 在 HSM 外生成密钥，以明文或密文导入分区 | ImportKey（plain 需策略允许）, UnwrapKey |
| **密钥封装迁移** | 使用 KEK 将密钥从本分区或另一 HSM 迁入/迁出 | WrapKey, UnwrapKey；KEK 可由 GenerateKey 或 DeriveKey 得到 |
| **密钥派生** | 从主密钥或共享秘密派生会话密钥或子密钥 | DeriveKey（KDF 见 5.5） |
| **密钥归档与恢复** | 长期不用密钥归档，需要时恢复（可选） | ArchiveKey, RestoreKey |
| **密钥轮换** | 生成新密钥、用新密钥加密/签名、旧密钥仅解密/验签后淘汰 | GenerateKey/GenerateKeyPair + 策略与业务约定 |

密钥属性建议包含：`exportable`（是否允许 Wrap）、`sensitive`、`modifiable`、`destroyable`、`key_usage`（encrypt/decrypt/sign/verify/wrap 等），与 PKCS#11 或 KMIP 属性可做映射。

---

### 5.2 对称算法

云 HSM 支持常用对称算法，包括 **TDES（3DES）**、**AES** 及国密 SM4 等；协议中 `algorithm` 字段建议使用表中「算法标识」或 OID。

| 算法标识 | 标准/出处 | 密钥长度（bit） | 分组/流 | 典型用途 |
|----------|-----------|-----------------|---------|----------|
| AES-128-CBC, AES-192-CBC, AES-256-CBC | NIST FIPS 197, ISO/IEC 18033-3 | 128/192/256 | 分组 128 | 通用加密 |
| AES-128-GCM, AES-256-GCM | NIST SP 800-38D, ISO/IEC 19772 | 128/256 | 分组 128 | 认证加密（推荐） |
| AES-128-CTR, AES-256-CTR | NIST SP 800-38A | 128/256 | 分组 128 | 流式加密 |
| AES-128-XTS, AES-256-XTS | NIST SP 800-38E, IEEE 1619 | 256/512 | 分组 128 | 存储/磁盘加密 |
| SM4-CBC, SM4-GCM, SM4-CTR | GM/T 0002, GB/T 32907 | 128 | 分组 128 | 国密对称 |
| **TDES / 3DES / TDEA** | NIST SP 800-67, FIPS 46-3, ANSI X9.52, ISO 8732 | 168（2-key 或 3-key） | 分组 64 | 兼容遗留、支付等（不推荐新用） |
| ChaCha20, ChaCha20-Poly1305 | RFC 8439, IETF | 256 | 流 | 移动/无 AES-NI 场景 |
| DES (仅兼容) | FIPS 46, ANSI X3.92 | 56 | 分组 64 | 仅兼容（禁用新用） |

- **TDES**：支持双密钥（K1-K2-K1）或三密钥（K1-K2-K3）TDEA；模式与 AES 类似（如 TDES-CBC、TDES-ECB），常用于与旧系统或支付标准（如 EMV、PCI）互操作。
- **模式与参数**：CBC/CTR 需提供 IV；GCM 需提供 IV/nonce 与可选 AAD，返回 tag；XTS 通常需 tweak key 或 sector 参数。
- **密钥类型**：对称密钥统一为 `symmetric`，由 `algorithm` 与 `length` 确定具体算法。

---

### 5.3 非对称算法

云 HSM 支持常用非对称算法，包括 **RSA**、**ECC**（椭圆曲线：ECDSA、ECDH 等）及可选 **PQC（后量子密码）**；协议中 `key_type` 与 `algorithm` 需与下表一致。

#### 5.3.1 RSA

| 算法标识 | 标准/出处 | 典型密钥长度 | 用途 |
|----------|-----------|--------------|------|
| RSA | PKCS#1, FIPS 186-4, ISO/IEC 9796-2 | 2048/3072/4096 bit | 加密、签名 |
| RSA-PSS | PKCS#1 v2.2, FIPS 186-4 | 同上 | 签名（推荐） |
| RSA-OAEP | PKCS#1 v2.2, ISO/IEC 18033-2 | 同上 | 加密（推荐） |

#### 5.3.2 ECC（椭圆曲线）

| 算法标识 | 标准/出处 | 典型曲线/长度 | 用途 |
|----------|-----------|---------------|------|
| ECDSA | FIPS 186-4, ANSI X9.62, ISO/IEC 14888-3 | P-256, P-384, P-521, secp256k1, brainpoolP256r1 等 | 签名 |
| ECDH | NIST SP 800-56A, ISO/IEC 15946-1 | 同上 | 密钥协商 |
| Ed25519 | RFC 8032, FIPS 186-5 | 256 bit | 签名 |
| X25519 | RFC 7748 | 256 bit | 密钥协商 |
| SM2 | GM/T 0003, GB/T 32918 | 256 bit 椭圆曲线 | 国密签名与加密 |
| DH（有限域） | FIPS 186-4, RFC 3526 | 2048/3072/4096 bit | 传统 DH 协商 |

- **密钥类型**：`RSA`, `EC`, `SM2`, `EdDSA` 等；密钥对由 GenerateKeyPair 生成，公钥可导出，私钥按属性决定是否可导出。
- **编码**：签名/验签、加密/解密时的数据与签名格式（如 RSA 裸值 vs PEM/DER、ECDSA r||s、SM2 格式）需在协议或附录中约定。

#### 5.3.3 后量子密码（PQC）

为应对量子计算威胁，云 HSM 可支持 **PQC（Post-Quantum Cryptography）** 算法，与现有 RSA/ECC 并存，供业务按需选用。以下以 NIST 后量子标准化结果为主，实现时可按产品需求支持子集。

| 算法标识 | 标准/出处 | 类型 | 用途 | 备注 |
|----------|-----------|------|------|------|
| ML-KEM (Kyber) | NIST FIPS 203, ISO/IEC 23837 | KEM | 密钥封装/协商 | NIST PQC 标准，替代 ECDH/RSA 用于密钥建立 |
| ML-DSA (Dilithium) | NIST FIPS 204, ISO/IEC 14888-5 | 数字签名 | 签名/验签 | NIST PQC 标准，替代 ECDSA/RSA 签名 |
| SLH-DSA (SPHINCS+) | NIST FIPS 205 | 数字签名 | 签名/验签 | 基于哈希，可选高安全级别 |
| FALCON | NIST PQC 候选, RFC 9497 | 数字签名 | 签名/验签 | 短签名，可选实现 |

- **KEM**：ML-KEM 用于密钥封装（Encapsulate/Decapsulate），与对称加密配合实现混合加密；协议可增加 `KeyEncapsulate` / `KeyDecapsulate` 命令或复用现有密钥协商语义。
- **签名**：ML-DSA、SLH-DSA、FALCON 等用于 Sign/Verify；密钥对生成、导入、证书绑定与 RSA/ECC 类似，算法标识单独约定（如 `ML-DSA-65`, `FALCON-512`）。
- **实现与合规**：PQC 支持为可选能力；产品可声明支持 NIST FIPS 203/204/205，并与传统算法共存以便迁移与合规。

---

### 5.4 证书管理

证书管理在 HSM 中通常体现为：**存储证书对象**、**用私钥签发证书**、**验证证书与链**；可选与 PKI 联动（CRL、OCSP）。

#### 5.4.1 证书相关命令

| 命令码（建议） | 命令名 | 说明 | 典型参数 | 典型响应 |
|----------------|--------|------|----------|----------|
| 0x0601 | StoreCertificate | 将证书存入分区（与密钥可关联） | cert_blob, label, key_handle_optional | cert_handle, cert_id |
| 0x0602 | GetCertificate | 按句柄/ID 读取证书（公钥证书可导出） | cert_handle_or_id | cert_blob, attributes |
| 0x0603 | DeleteCertificate | 删除证书对象 | cert_handle_or_id | — |
| 0x0604 | ListCertificates | 列举证书（可按属性过滤） | filter_subject, filter_issuer, max_count, cursor | cert_ids[], next_cursor |
| 0x0605 | SignCertificateRequest | 使用分区内 CA 私钥签发证书（CSR → 证书） | ca_key_handle, csr_blob, validity_days, extensions | cert_blob |
| 0x0606 | VerifyCertificate | 验证证书签名与链（可选 CRL/OCSP） | cert_blob, optional_chain, check_revocation | valid, reason_if_invalid |
| 0x0607 | GetCertificateInfo | 解析证书信息（不校验签名） | cert_blob_or_handle | subject, issuer, serial, not_before, not_after, key_usage, extensions |

- **证书格式**：X.509 DER 或 PEM；协议中可统一用 Base64(DER) 或二进制。
- **CRL/OCSP**：VerifyCertificate 可接受 CRL 或 OCSP 响应作为输入，或由服务端配置默认 CRL/OCSP 端点（可选）。

#### 5.4.2 证书与密钥关联

- 导入或生成密钥对后，可将对应证书通过 StoreCertificate 存入同一分区，并在属性中关联 `key_handle`，便于 Sign/Verify 时按证书找私钥。
- 签发证书（SignCertificateRequest）使用分区内 CA 私钥，适用于内部 PKI 或子 CA。

---

### 5.5 摘要、MAC 与密钥派生

#### 5.5.1 摘要算法

| 算法标识 | 标准/出处 | 输出长度 | 备注 |
|----------|-----------|----------|------|
| SHA-224, SHA-256, SHA-384, SHA-512 | FIPS 180-4, ISO/IEC 10118-3 | 224/256/384/512 bit | NIST 标准 |
| SHA3-224, SHA3-256, SHA3-384, SHA3-512 | FIPS 202, ISO/IEC 10118-3 | 同上 | 海绵构造 |
| SM3 | GM/T 0004, GB/T 32905 | 256 bit | 国密摘要 |
| MD5, SHA-1 | 历史 | 128/160 bit | 仅兼容遗留，不推荐新用 |

Digest 命令：输入 `data`，输出 `digest`；大文件建议分块或约定单次上限。

#### 5.5.2 MAC

| 算法标识 | 标准/出处 | 说明 |
|----------|-----------|------|
| HMAC-SHA256, HMAC-SHA384, HMAC-SHA512 | FIPS 198-1, RFC 2104 | 基于哈希的 MAC |
| HMAC-SM3 | GM/T 0004 | 国密 HMAC |
| AES-GCM (tag), AES-GMAC | NIST SP 800-38D | 认证加密中的 tag 或纯 GMAC |
| SM4-GMAC | GM/T 0002 | 国密 GMAC |

MAC 命令：输入 `key_handle`, `data`，输出 `mac`；VerifyMAC 输入 `key_handle`, `data`, `mac`，返回是否有效。

#### 5.5.3 密钥派生（KDF）

| 算法标识 | 标准/出处 | 输入 | 用途 |
|----------|-----------|------|------|
| NIST SP 800-108 (Counter/Feedback/DPI) | NIST SP 800-108 | key, label, context, length | 从密钥派生子密钥 |
| HKDF (HKDF-Extract, HKDF-Expand) | RFC 5869 | salt, ikm, info, length | 通用 KDF |
| PBKDF2 | PKCS#5, RFC 8018 | password, salt, iter, length | 口令派生密钥 |
| NIST SP 800-56A / 56C (Concat KDF) | NIST SP 800-56A/56C | shared_secret, other_info, length | ECDH/DH 后派生 |
| SM2 密钥派生 | GM/T 0003 | 协商共享点等 | 国密协商后派生 |

DeriveKey 命令：`base_key_handle`（或 password/salt 用于 PBKDF2）、`kdf_algorithm`、`salt`、`info`/`context`、`length`、派生密钥的 `attributes`；返回 `key_handle`/`key_id`。

---

### 5.6 标准与规范索引

下表汇总本方案涉及的国际与国密标准，便于实现与合规对照。

| 类别 | 标准编号 | 名称/内容 |
|------|----------|-----------|
| **对称** | NIST FIPS 197 | AES |
| | NIST SP 800-38A/B/C/D/E | 分组密码模式（CBC, CTR, GCM, XTS 等） |
| | ISO/IEC 18033-3 | 分组密码 |
| | GM/T 0002, GB/T 32907 | SM4 |
| | ANSI X3.92 | DES |
| | ANSI X9.52, NIST SP 800-67 | TDES/3DES |
| **非对称** | PKCS#1 (RSA Labs) | RSA 加密与签名 |
| | FIPS 186-4/186-5 | 数字签名（RSA, ECDSA, EdDSA） |
| | NIST SP 800-56A | EC 密钥协商 |
| | ANSI X9.62 | ECDSA |
| | ISO/IEC 14888-3 | 数字签名 |
| | GM/T 0003, GB/T 32918 | SM2 |
| **后量子 PQC** | NIST FIPS 203 | ML-KEM (Kyber) 密钥封装 |
| | NIST FIPS 204 | ML-DSA (Dilithium) 数字签名 |
| | NIST FIPS 205 | SLH-DSA (SPHINCS+) 数字签名 |
| | ISO/IEC 23837 | 后量子 KEM |
| | ISO/IEC 14888-5 | 后量子签名 |
| **摘要** | FIPS 180-4 | SHA-2 |
| | FIPS 202 | SHA-3 |
| | ISO/IEC 10118-3 | 哈希 |
| | GM/T 0004, GB/T 32905 | SM3 |
| **MAC/KDF** | FIPS 198-1 | HMAC |
| | NIST SP 800-108 | 基于密钥的 KDF |
| | NIST SP 800-56C | 协商后 KDF |
| | PKCS#5 / RFC 8018 | PBKDF2 |
| | RFC 5869 | HKDF |
| **证书与 PKI** | ITU-T X.509 | 证书与 CRL |
| | RFC 5280 | 证书与 CRL 轮廓 |
| | PKCS#10 | CSR |
| **通用** | PKCS#11 | 密码令牌接口（命令与属性可映射） |
| | OASIS KMIP | 密钥管理互操作协议 |

实现时可按产品需求声明支持的算法子集与标准符合性（如 FIPS 140-2/3、国密型号等），并在协议中仅暴露已支持的 `algorithm` 与 `key_type`。

---

## 六、安全假设与威胁缓解

### 6.1 信任边界

- **多租户共享实例**：云厂商/运维在逻辑上可访问宿主机与进程，但通过密钥不出域、审计不可篡改等设计，降低密钥与日志被滥用的风险；若需“运维不可见密钥”，需采用单租户专属 HSM 或可信执行环境（TEE）等更强模型。
- **单租户专属实例**：信任边界可收缩至仅该租户与受控运维，密钥材料与云厂商逻辑隔离程度更高。

方案中应明确所采用的信任模型（例如“多租户共享下仅逻辑隔离”或“单租户专属”），以便合规与审计评估。

### 6.2 威胁与缓解

| 威胁 | 缓解措施 |
|------|----------|
| 伪造请求、冒充租户/用户 | 强认证（API Key/OAuth2/Login）、传输层 TLS、请求中绑定租户/用户且服务端校验 |
| 重放攻击 | 请求中携带 nonce 或时间戳，服务端校验唯一性/时效；会话 token 短期有效并绑定连接或 IP（按策略） |
| 越权访问其他租户密钥或审计 | 严格分区与命名空间隔离、所有访问路径校验租户与权限、审计日志只读且按租户隔离 |
| 密钥导出滥用 | 默认密钥不可明文导出；仅通过 WrapKey 等受控方式在授权策略下导出（如仅 KEK 加密后的密文） |
| 拒绝服务（资源耗尽） | 限流、连接与会话数限制、按租户配额、超时与熔断 |

---

## 七、可选扩展

### 7.1 与 PKCS#11 / KMIP 的映射

- 可在附录或单独文档中给出本协议**命令码、对象类型、属性**与 PKCS#11 或 KMIP 的对照表，便于已有 PKCS#11/KMIP 客户端适配或网关转换。
- 例如：本协议 GenerateKey 对应 PKCS#11 C_GenerateKey；密钥属性（算法、长度、可导出性等）与 PKCS#11 属性表对应。

### 7.2 多地域与密钥复制

- 多地域部署时，密钥复制策略（同步/异步、是否允许跨域复制）需单独设计；协议可增加“密钥版本/副本标识”等字段以支持一致性语义。
- 复制过程需保证密钥始终在加密或安全通道内传输，且符合合规要求。

### 7.3 高可用与故障切换

- 服务多副本与主备切换时，需约定**会话迁移或重建**策略：如支持无状态会话（仅靠 token 在任意节点校验），或故障时要求客户端重新 Login 并重试。
- 协议中 request_id、幂等与重试建议在规范中明确，以便客户端实现可靠调用。

---

## 术语表

| 术语 | 说明 |
|------|------|
| HSM | Hardware Security Module，硬件安全模块；本方案中泛指提供密钥与密码运算的服务能力 |
| 租户 | 使用云 HSM 的独立客户或业务单元，是隔离与计费的基本单位 |
| 分区 / Partition | 传统 HSM 中的逻辑隔离单元；本方案中每个租户对应一个逻辑分区 |
| Slot | 与分区类似，常指 HSM 上的逻辑槽位，用于存放密钥与对象 |
| 会话 | 客户端登录后建立的上下文，用于携带身份与分区绑定，并在一段时间内复用 |
| Wrap/Unwrap | 使用密钥加密密钥（KEK）对目标密钥进行加密导出或解密导入，实现受控密钥迁移 |
| PKCS#11 | 公钥密码标准之一，定义与密码设备交互的 API 与对象模型 |
| KMIP | Key Management Interoperability Protocol，密钥管理互操作协议 |
| 审计日志 | 记录所有 HSM 命令调用与结果的日志，按租户隔离、不可篡改，供合规与取证使用 |
| 运行日志 | 服务端运维与排障用日志（连接、错误、性能等），与审计日志分离 |
| TDES / 3DES | Triple DES，三重数据加密算法，ANSI X9.52 / NIST SP 800-67，用于遗留与支付场景 |
| PQC | Post-Quantum Cryptography，后量子密码，抗量子计算攻击的算法（如 NIST ML-KEM、ML-DSA） |

---

*文档版本：1.3 | 变更记录：初稿；v1.1 增加第五章命令与算法规范详述；v1.2 扩展 3.3 为完整「日志与审计」设计；v1.3 明确 TDES/AES/RSA/ECC 支持并新增 5.3.3 后量子密码（PQC）、标准索引与术语表*
