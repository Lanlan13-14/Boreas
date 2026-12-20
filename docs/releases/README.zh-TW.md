# Boreas v4 發佈流程

## 取得版本

版本制品、SHA256 清單和原始碼封存檔發布於 [GitHub Releases](https://github.com/Lanlan13-14/Boreas/releases)。選擇符合作業系統和 CPU 架構的套件，並驗證下載檔案：

```sh
sha256sum --check SHA256SUMS
```

Windows 和 macOS 請使用平台對應的校驗工具。Linux 動態二進位套件包含 `boreas` 和 `SHA256SUMS`。

## 發佈通道

專案提供開發預發佈和穩定發佈。開發預發佈標籤格式為 `vX.Y.Z-pre.N`；穩定版使用 `vX.Y.Z`。發佈工作流程會建置、測試並封裝 Linux x86_64/aarch64、Windows x86_64 和 macOS x86_64/aarch64，並附上發佈 manifest 和校驗和。

Linux 另提供啟用 `openssl-inner-tls` 的 pq768 建置。OpenWrt 套件對應所列裝置架構。

## 維護者發佈步驟

1. 在 `main` 確認發佈提交和版本。
2. 在 GitHub Actions 執行 **Release / Build, verify and publish**，輸入標籤，例如 `v0.1.0-pre.19`。
3. 等待所有目標建置、相容性檢查、套件驗證和發佈工作完成。
4. 在 Releases 頁面核對標籤、原始提交、制品名稱和 `SHA256SUMS`。

已存在的標籤和 Release 不會被覆寫；每次發佈使用新標籤。

## 安裝與升級

- [安裝指南](../deployment/INSTALL.zh-TW.md)
- [升級指南](../upgrade/README.zh-TW.md)
- [設定契約](../config-v4-contract.zh-TW.md)
