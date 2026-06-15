# GitHub 提交与 Pages 部署说明

## 一、将代码推送到 GitHub

### 1. 在 GitHub 创建仓库

1. 打开 [https://github.com/new](https://github.com/new)
2. 仓库名建议：`HSM_Project`（或自定义）
3. 选择 **Public** 或 **Private**
4. **不要**勾选 “Add a README”（本地已有代码）
5. 创建仓库

### 2. 本地推送

在项目根目录执行（将 `YOUR_USERNAME` 和 `YOUR_REPO` 替换为实际值）：

```bash
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPO.git
git push -u origin main
```

## 二、启用 GitHub Pages

本仓库已包含工作流 [`.github/workflows/pages.yml`](../.github/workflows/pages.yml)，使用 **GitHub Actions** 从 `docs/` 目录构建 Jekyll 站点并发布。

### 步骤

1. 推送代码到 `main` 分支后，打开仓库 **Settings → Pages**
2. **Build and deployment → Source** 选择：**GitHub Actions**
3. 在 **Actions** 页签中查看 **Deploy GitHub Pages** 工作流是否成功
4. 部署成功后访问：

   `https://<你的用户名>.github.io/<仓库名>/`

   例如：`https://lvxuan2013.github.io/HSM_Project/`

### 站点内容

| 页面 | 说明 |
|------|------|
| 首页 | `docs/index.md` |
| 设计方案 | `docs/云HSM设计方案.md` → `/design.html` |
| 用户指导 | `docs/云HSM用户使用指导.md` → `/user-guide.html` |

## 三、说明

- **GitHub Pages** 仅托管静态文档站点，**不能**直接运行 FastAPI 后端。
- 云 HSM API 与 Web 控制台需在本地或云服务器运行，参见 [README](../README.md)。
