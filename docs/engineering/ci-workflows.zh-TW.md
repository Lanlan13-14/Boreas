# GitHub Actions

## 現行工作流程

| 檔案 | 職責 | 處置 | 理由 |
|---|---|---|---|
| `ci.yml` | Rust 格式、Clippy、測試及工具檢查 | 保留：唯一日常門禁 | PR 與 `main` push 僅執行一份通用檢查。 |
| `security.yml` | RustSec 與依賴審計 | 保留：安全門禁 | 依安全檔變更、排程或手動執行。 |
| `linux-system.yml` | OpenSSL、Linux tunnel、真實 TUN 與 netns | 保留：手動 | 高成本特權網路測試按需執行。 |
| `release.yml` | 平台套件、原始碼、校驗和及 GitHub Release | 保留：tag 或手動 | 發佈時才跑平台矩陣；tag 選擇 prerelease/stable。 |
| `business-data.yml` | BUSINESS 資料面測試 | 刪除 | workspace 與 Linux 驗收已涵蓋。 |
| `core-mesh.yml` | Core mesh 測試 | 刪除 | Linux 驗收已涵蓋。 |
| `reconnect-recovery.yml` | 重連恢復測試 | 刪除 | workspace 測試已涵蓋。 |
| `revocation.yml` | 撤銷測試 | 刪除 | workspace 測試已涵蓋。 |
| `ws-redirect.yml` | WebSocket redirect | 刪除 | 綁定已退役分支。 |
| `wss-fallback.yml` | WSS fallback | 刪除 | 與現有測試重複。 |
| `dependencies.yml` | RustSec 與依賴審計 | 合併至 `security.yml` | 僅保留一份安全流程。 |
| `deploy.yml` | 部署腳本檢查 | 刪除 | 與工具及整合檢查重複。 |
| `interop.yml` | 協定互通 | 刪除 | workspace 協定測試已涵蓋。 |
| `native-device.yml` | Windows/macOS TUN 裝置矩陣 | 刪除 | 平台套件留在發佈階段建置。 |
| `openwrt.yml` | OpenWrt 套件 | 刪除 | Release 負責產生套件。 |
| `perf-gate.yml` | Direct/WSS 效能基準 | 刪除 | 基準不再隨推送觸發。 |
| `performance.yml` | Route/MTU 驗收 | 刪除 | 與網路驗收重複。 |
| `platforms.yml` | 五平台開發建置 | 刪除 | 僅於發佈時執行平台矩陣。 |
| `publish-prerelease.yml` | Release 發佈 | 合併至 `release.yml` | 單一入口保留 prerelease/stable。 |
| `refresh-lock.yml` | lockfile 維護 | 刪除 | 主 CI 已檢查已提交的 lockfile。 |
| `refresh-vectors.yml` | 協定向量產生 | 刪除 | 夾具產生屬維護工作，不是 CI。 |
| `release-promotion-gate.yml` | 發佈狀態報告 | 刪除 | 不產生產品套件，也無強制門禁。 |
| `sandbox-diagnostics.yml` | 沙箱證據報告 | 刪除 | 報告沒有發佈端消費者。 |

原有 22 個 workflow 精簡為四個。`ci.yml` 是唯一 PR/main push 建置、lint 與測試門禁。安全檢查按相關變更、排程或手動執行；特權網路驗收手動執行；平台建置僅於發佈 tag 或手動發佈時執行。
