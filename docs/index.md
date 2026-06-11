---
layout: default
title: 云 HSM 项目
---

# 云 HSM 项目

多租户云 HSM 服务：密钥管理、加解密、签名验签、MAC、证书与审计，配套设计方案与用户使用指导。

## 文档

- [云 HSM 设计方案](design.html)
- [云 HSM 用户使用指导](user-guide.html)

## 快速开始（本地运行 API）

```bash
git clone https://github.com/YOUR_USERNAME/HSM_Project.git
cd HSM_Project
pip install -r requirements.txt
set PYTHONPATH=src          # Windows
export PYTHONPATH=src       # Linux/macOS
python -m uvicorn hsm_server.main:app --host 0.0.0.0 --port 8000
```

- Web 登录：`http://localhost:8000/web/login`
- API 命令：`POST http://localhost:8000/v1/command`
- 健康检查：`GET http://localhost:8000/health`

## 演示账户

| 角色 | 租户 | 用户 | PIN |
|------|------|------|-----|
| 普通用户 | tenant-1 | user1 | pin-111 |
| 管理员/审计 | tenant-1 | auditor1 | pin-audit-1 |

## 仓库

源代码与测试见 [GitHub 仓库](https://github.com/YOUR_USERNAME/HSM_Project)。

> 说明：GitHub Pages 仅托管**文档站点**；FastAPI 服务需在本地或云主机运行。
