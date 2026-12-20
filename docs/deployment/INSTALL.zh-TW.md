# Boreas v4 Linux 安裝指南

Boreas v4 使用一份設定檔啟動。本指南說明 Linux 二進位程式、Core/Edge 設定、設定檢查和 systemd。

## 安裝程式

Boreas 需要在建置時啟用 OpenSSL inner-TLS 支援。安裝符合主機架構的二進位程式，發行檔案列於 [Releases](https://github.com/Lanlan13-14/Boreas/releases)。

```sh
boreas --version
```

## 放置設定

```sh
sudo install -d -m 0700 /etc/boreas
sudo install -m 0600 core.toml /etc/boreas/core.toml
```

Edge 主機改用 `edge.toml`。每份設定以 `version = 4` 開始，描述一個節點。網路管理員提供節點的私有憑據和簽名網路材料；Core 設定也包含監聽地址和 Core 控制證據。

## 檢查並啟動

```sh
boreas config check /etc/boreas/core.toml
boreas config show /etc/boreas/core.toml --redacted
boreas config digest /etc/boreas/core.toml
sudo boreas /etc/boreas/core.toml
```

Edge 主機使用自己的 `edge.toml` 路徑。`check` 驗證設定結構；`show --redacted` 顯示遮蔽視圖；`digest` 輸出標準化摘要。三個命令都不會修改檔案。

## systemd

建立 `/etc/systemd/system/boreas.service`：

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

將設定路徑改為此主機的 Core 或 Edge 檔案，再載入並啟動服務：

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas.service
sudo journalctl -u boreas.service -f
```

## 更新二進位程式

安裝新版後重新啟動服務：

```sh
sudo systemctl stop boreas.service
sudo install -m 0755 boreas.new /usr/local/bin/boreas
sudo systemctl start boreas.service
sudo systemctl status boreas.service
```

替換二進位程式不會改動 `/etc/boreas` 中的設定和網路憑據。編輯前先備份設定，並依[設定契約](../config-v4-contract.zh-TW.md)確認欄位。

## 延伸閱讀

- [升級指南](../upgrade/README.zh-TW.md)
- [Core 設定範例](../config/core.example.toml)
- [Edge 設定範例](../config/edge.example.toml)
- [身分材料](../enrollment/README.zh-TW.md)
