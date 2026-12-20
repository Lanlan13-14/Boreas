# Boreas v4 升级

## 升级二进制

Boreas 配置和网络材料保存在配置目录中。更新程序时替换二进制并重启服务即可：

```sh
sudo systemctl stop boreas.service
sudo install -m 0755 boreas.new /usr/local/bin/boreas
sudo systemctl start boreas.service
sudo systemctl status boreas.service
```

使用 OpenWrt procd 的设备，在相应 init 脚本中重启服务。

## 升级配置

升级前备份当前配置：

```sh
sudo cp -a /etc/boreas/config.toml /etc/boreas/config.toml.bak
```

使用 `boreas config check <file>` 检查配置，使用 `boreas config show <file> --redacted` 查看脱敏内容，使用 `boreas config digest <file>` 记录规范化摘要。检查通过后切换服务使用的配置文件并重启 Boreas。

网络 ID、根 pin、私有凭据、签名策略和授权材料由网络管理方维护。配置字段以 [v4 配置契约](../config-v4-contract.zh-CN.md)为准。

## 官方二进制更新

Linux/systemd 主机可使用带签名发布清单的更新流程：

```sh
boreas update verify MANIFEST ARTIFACT ED25519_SIG MLDSA65_SIG
boreas update apply --confirm-manifest-sha256 SHA256 MANIFEST ARTIFACT ED25519_SIG MLDSA65_SIG
```

在线更新通过已安装的发布信任根验证签名清单和目标制品。按命令提示对清单摘要进行人工核对后，再提交该摘要执行更新。

## 相关文档

- [安装指南](../deployment/INSTALL.md)
- [配置参考](../config/README.md)
- [发布说明](../releases/README.md)
