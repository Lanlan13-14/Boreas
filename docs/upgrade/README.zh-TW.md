# Boreas v4 升級

## 更新二進位程式

Boreas 設定和網路材料保存在執行檔之外。替換二進位程式並重新啟動服務：

```sh
sudo systemctl stop boreas.service
sudo install -m 0755 boreas.new /usr/local/bin/boreas
sudo systemctl start boreas.service
sudo systemctl status boreas.service
```

使用 OpenWrt procd 的裝置，透過該裝置的 init 腳本重新啟動服務。

## 更新設定

先備份目前設定：

```sh
sudo cp -a /etc/boreas/config.toml /etc/boreas/config.toml.bak
```

使用 `boreas config check <file>` 驗證設定，使用 `boreas config show <file> --redacted` 檢視遮蔽內容，並使用 `boreas config digest <file>` 記錄標準化摘要。驗證完成後切換服務設定路徑並重新啟動 Boreas。

網路 ID、根 pin、私有憑據、簽名策略和授權材料由網路管理員維護。請參閱 [v4 設定契約](../config-v4-contract.zh-TW.md)。

## 簽名發佈更新

Linux/systemd 主機可使用簽名發佈 manifest 更新：

```sh
boreas update verify MANIFEST ARTIFACT ED25519_SIG MLDSA65_SIG
boreas update apply --confirm-manifest-sha256 SHA256 MANIFEST ARTIFACT ED25519_SIG MLDSA65_SIG
```

線上更新使用已安裝的發佈信任根驗證 manifest 和制品。確認驗證步驟顯示的 manifest 摘要後，將完全相同的摘要傳給 `apply`。

## 相關指南

- [安裝指南](../deployment/INSTALL.zh-TW.md)
- [設定參考](../config/README.zh-TW.md)
- [發佈](../releases/README.zh-TW.md)
