# BimmerLab Cloud Release

私有云端发布仓库：由 Cloudflare Worker 在手机管理后台提交审核/发版任务后触发 `repository_dispatch`，GitHub Actions 使用加密 Secret 中的打包密钥完成验签、按 VIN 重签并上传到更新站点。本地电脑无需开机在线。

- `release_runner.py`：拉取 Worker 待处理任务、处理审核下发和测试版/正式版发布、回传状态
- `update_publisher.py` / `toolbox_core.py` / `bota_pack.py` / `admin_flash.py` / `component_flash.py`：现有发布与加密核心
- `.github/workflows/release.yml`：云端工作流

Secrets（Repository Settings → Secrets and variables → Actions）：
- `BOTA_SECRET_KEY`
- `BOTA_SIGN_PRIVATE_PEM`
- `BOTA_SIGN_PUBLIC_PEM`
- `BIMBER_SITE`
- `BIMBER_ADMIN_KEY`
- `BIMBER_UPDATE_TOKEN`
