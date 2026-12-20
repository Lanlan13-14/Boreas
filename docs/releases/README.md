# Boreas v4 发行流程

## 获取版本

当前版本的制品、SHA256 清单和源代码包发布在 [GitHub Releases](https://github.com/Lanlan13-14/Boreas/releases)。选择与操作系统和 CPU 架构匹配的包，并校验下载文件：

```sh
sha256sum --check SHA256SUMS
```

Windows 和 macOS 使用平台对应的校验工具。Linux 动态二进制包包含 `boreas` 和 `SHA256SUMS`。

## 发布通道

项目提供开发预发布和稳定发布。开发预发布标签格式为 `vX.Y.Z-pre.N`；稳定版使用 `vX.Y.Z`。发布工作流会为 Linux x86_64/aarch64、Windows x86_64 和 macOS x86_64/aarch64 构建、测试和打包，并附带发布清单及校验和。

Linux 另外提供启用 `openssl-inner-tls` 的 pq768 构建。OpenWrt 包面向对应目标架构。

## 维护者发布步骤

1. 在 `main` 确认发布提交和对应版本。
2. 通过 GitHub Actions 的 **Release / Build, verify and publish** workflow 输入标签，例如 `v0.1.0-pre.19`。
3. 等待所有目标构建、兼容性检查、打包校验和发布步骤完成。
4. 在 Releases 页面核对标签、源提交、制品名和 `SHA256SUMS`。

已存在的标签和 Release 不会被覆盖；新版本使用新的标签。

## 安装和升级

- [安装指南](../deployment/INSTALL.md)
- [升级指南](../upgrade/README.md)
- [配置契约](../config-v4-contract.zh-CN.md)
