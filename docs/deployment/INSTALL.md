# Boreas v4 安装指南

Boreas v4 的启动参数只有一个配置文件。下面说明 Linux 主机的二进制安装、Core/Edge 配置、配置检查和 systemd 启动。

## 安装程序

Boreas 需要在构建时启用 OpenSSL inner-TLS 支持。安装与主机架构相符的二进制，发行文件见 [Releases](https://github.com/Lanlan13-14/Boreas/releases)。

```sh
boreas --version
```

## 放置配置

```sh
sudo install -d -m 0700 /etc/boreas
sudo install -m 0600 core.toml /etc/boreas/core.toml
```

Edge 主机放置 `edge.toml`。每份配置以 `version = 4` 开头，且只描述一个节点。网络管理员提供该节点需要的私有凭据和签名网络材料；Core 配置还包含监听地址和 Core 控制证据。

## 检查并启动

```sh
boreas config check /etc/boreas/core.toml
boreas config show /etc/boreas/core.toml --redacted
boreas config digest /etc/boreas/core.toml
sudo boreas /etc/boreas/core.toml
```

Edge 使用对应的 `edge.toml` 路径。`check` 验证配置结构；`show --redacted` 显示脱敏视图；`digest` 输出规范化摘要。三个命令都不会修改文件。

## systemd

创建 `/etc/systemd/system/boreas.service`：

```ini
[Unit]
Description=Boreas
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/boreas /etc/boreas/config.toml
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

将配置路径设为该主机的 Core 或 Edge 文件，然后加载并启动服务：

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas.service
sudo journalctl -u boreas.service -f
```

## 更新二进制

安装新版本后重启服务：

```sh
sudo systemctl stop boreas.service
sudo install -m 0755 boreas.new /usr/local/bin/boreas
sudo systemctl start boreas.service
sudo systemctl status boreas.service
```

配置和网络凭据保存在 `/etc/boreas`，不随二进制替换。更新前备份配置，并按 [配置契约](../config-v4-contract.zh-CN.md)检查字段。

## 继续阅读

- [升级指南](../upgrade/README.md)
- [Core 配置示例](../config/core.example.toml)
- [Edge 配置示例](../config/edge.example.toml)
- [身份材料](../enrollment/README.md)
