# Boreas Next 验收与 GitHub CI 计划（Phase A）

> 状态：计划与事实核对，不是验收通过记录。基线为 GitHub `main` 的
> `8bde51f5e4d0e32b2eb5d3addd37f0e7088f833b`（远端标签 `v0.1.0-pre.17` 指向该提交）。
> 需求以 [架构提案 v2](../../Boreas-Next-Architecture-Proposal.zh-CN.md) 与
> [实施记录](boreas-next-implementation.zh-CN.md) 为准。
>
> 本文只从工作区静态读取工作流、脚本和既有证据；**没有**在本机编译、运行 Rust、
> 修改工作流、改变 Git 状态或触发任何发布。文中每条结论都按证据类型标注：
> `[事实]` 已从仓库文件读到的当前状态；`[实测]` 附有可追溯运行/报告数字，且只对
> 其点名提交有效；`[未运行]` 没有证据，不能当作通过；`[建议]` 需要另行评审的改动；
> `[待核查]` 仓库文件无法证明、必须由仓库设置或人工确认的事项。

## 0. 结论摘要

1. `[事实]` 基线 `8bde51f` 中没有 Phase A 的 9 项契约产物；实施记录写明契约“编写中，
   尚未封定”。`[建议]` 本文不把“当前未落地”写成永久结论：契约随集成提交进入受审分支后，
   必须在 §1 表中逐项登记**评审状态**（未提交 / 已提交待评审 / 已评审通过，附评审人与
   提交 SHA）。未发布到受审提交、或只有文件没有评审记录的，一律按“未封定”处理，
   既不能算通过，也不应据此否定并行的编写工作。
2. `[事实]` 分支保护已确认关闭（lead 核对 `protected=false`）。因此“必需检查”只能
   靠流程与评审执行；本文按**实际会触发的 workflow** 而非保护规则来定义门槛。
3. `[事实]` 在 `work/boreas-next` 上直接 push **不会**触发 `ci.yml` 与 `rust-tls.yml`：
   两者的 `push.branches` 是硬编码列表，不含该分支（`ci.yml:5`、`rust-tls.yml:11`）。
   该分支上实际能自动跑的是 `dependencies.yml`、`linux-system.yml` 及路径匹配的少量作业。
4. `[事实]` 本次已接线：`work/boreas-next` → `main` 的同仓库非草稿 PR 会在该 PR 的
   **测试合并提交**上跑 `ci.yml`、`rust-tls.yml` 的 6 个功能用例 + delayed/WSS/Direct/GSO
   串行 + `mandatory-acceptance`，以及 `pre10-perfgate` 的严格 500 Mbps；其他来源的 PR
   与改动前完全一致（只跑构建/单测 + pre10），既有 push 分支、`workflow_dispatch` 与
   pre10 均未关闭。实现与边界见 §3.3。
   `[事实]` 该合并提交**不会**原样成为 `main` 的提交，所以证据不是靠 SHA 相等沿用；
   绑定方式是“树相同 + base/head 未变”，且 `main` 必须重新验收后才可以发布（§3.1、§3.3-7）。
5. `[事实]` 500 Mbps 门槛在所有正式档位统一使用十进制 500，不存在 1000 Mbps 门槛：
   `rust-tls.yml:1335`（WSS 一般档）、`1364`（Direct）、`1384`（失败后诊断）、`1426`（GSO）；
   `tools/release/pre10_perf_common.py:12`（16 格中位数门槛）。作业内部名 `gigabit`
   只是历史命名，不是 1000 Mbps 要求。
6. `[事实]` 本次把 `DIRECT` 显式化：`serial-performance` 输出 `direct`，
   `mandatory-acceptance` 的枚举为 FUNCTIONAL/DELAYED/GIGABIT/DIRECT/GSO/PERFORMANCE
   （`rust-tls.yml:1486`），任一项不是 `success`（含 `skipped`、失败、空值）即失败；
   摘要同时打印 `tested_sha`、`next_pr`/原因、PR 号与 base SHA。
7. `[事实]` 现有 runner 实测硬件是 **AMD EPYC 9V74 80-Core**（Genoa/9004 世代），
   四逻辑 CPU（`docs/engineering/pre10-performance-baseline.json:40`、`pre10-validation.md:35`）。
   仓库里**没有任何 EPYC 7003 的吞吐实测**。因此“EPYC 7003 上 500 Mbps 可接受”
   在数值上已由统一 500 门槛满足，但**没有 7003 实测证据**。
8. `[事实]` `release-promotion-gate.yml` 读取的评审账本
   `docs/engineering/release-evidence/gates.json`（`tools/release/promotion_ledger.py:8`）
   在当前 `main` 与其历史中**都不存在**（`git cat-file -e origin/main:...` 失败，
   `git log --all -- ...` 为空）。该工作流今天必然在加载账本处失败；这是 fail-closed
   的现状，不是缺陷，但意味着“生产晋升路径尚未可用”，不能拿它当发布前的绿灯。
9. `[事实]` 发布链**不使用任何 GitHub Secrets**：全部工作流 `grep secrets\.` 无匹配。
   预发行发布只用 `github.token`（`publish-prerelease.yml:716`，`permissions: contents: write`）；
   生产晋升门槛依赖仓库 Variables、`production-promotion` Environment 与离线签名 bundle。
10. `[建议]` 本次不新增 EPYC 专属阈值，也不做机型分类；CPU 只保留原有 `lscpu` 原始输出。
    任何按型号自动放宽都会与 `pre10-performance-merge-gate.md:28` 明示的
    “no CPU-model waiver”冲突，并制造假绿风险。

## 1. Phase A 逐项验收（契约先于实现）

Phase A 的产物是契约与测试矩阵，不是可执行能力。`[事实]` 基线 `8bde51f` 中这 9 项均未发布；
这些契约正在按实施记录并行编写。本文只维护**评审状态**，不把“基线没有”写成最终判定；
`[未运行]` 任何 CI 结果也不能替代契约评审。

| ID | 提案要求（§15 Phase A） | 交付物 | 机械可检查部分（后续阶段） | 评审状态 |
|---|---|---|---|---|
| A1 | Network/Session/Stream 状态机 | 三份状态机（状态、事件、非法迁移、终态） | Phase B 起用驱动测试覆盖每条迁移 | 基线未发布；待提交评审 |
| A2 | 统一认证 + Attachment 状态机，禁止按地址来源分叉信任 | 与 A1 交叉引用的接入状态机 | 静态/动态客户端跑同一套负例 | 基线未发布；待提交评审 |
| A3 | Device/Group/Session 身份 | 身份与有效期独立性表（对应 §14 第 6、10、14 条） | 共享组并发用例（M3） | 基线未发布；待提交评审 |
| A4 | AddressLease/RouteGrant/EndpointSet | 对象关系图 + 所有权转移与回收规则 | 租约到期/释放/隔离期（N7、M2） | 基线未发布；待提交评审 |
| A5 | 邀请事务与多 Core 故障语义 | 事务点、幂等键、崩溃恢复状态表 | 邀请并发/崩溃/磁盘满（N8） | 基线未发布；待提交评审 |
| A6 | Core/Edge 自包含单文件配置、Core 可选目录分片、`boreas <config>` 启动契约 | 配置 schema 与启动契约（先于内部材料映射） | 单文件/分片同哈希（N10） | 基线未发布；待提交评审 |
| A7 | 分片固定枚举、严格合并、重复拒绝、权限、规范哈希、脱敏预览、reload 原子性 | 合并与错误分类规范 | 重复/未知/隐藏/软链/权限（N10、N11） | 基线未发布；待提交评审 |
| A8 | EdgeAccessRevoker 授权、RevokeAccess/RevokeIdentity、优先事件、ACK、撤销账本 | 撤销状态机 + ACK/离线语义 | 跨 Core 撤销（M5、N5、N6） | 基线未发布；待提交评审 |
| A9 | 消息状态图、对象关系图、错误分类、资源预算表 | 四张图/表 | 预算表是 P5（控制面在满载下的延迟）的**唯一**阈值来源 | 基线未发布；待提交评审 |

`[事实]` §16 的预算只写“在预算内完成”（§16.1），撤销只要求“记录真实毫秒级延迟分布”
（§16.4A），§14 也没有数值。因此**控制面延迟阈值必须由 A9 的资源预算表定义**，CI 不得自行编造数字。
在 A9 落地前，P5 只能是“已设计、未运行”，不能写成通过。

Phase A 退出门槛（`[建议]`，全部为人工评审证据，因为纯文档变更不触发代码工作流）：
A1–A9 九份产物齐备；互相引用的对象名与状态名一致；A9 的预算表给出每个数值的测量方法与
失败判定；四份契约（协议帧/会话、配置与迁移、接入生命周期、验收）交叉审核记录写明评审人、
日期与候选提交；验收矩阵中每个“必需”项都能指向一个**已存在**的夹具或有明确 owner 的新建项。

## 2. 工作流事实映射（按实际触发）

`[事实]` 以下内容直接读自工作流文件的 `on:` 与 job `if:`，不依赖分支保护设置。

| 工作流 | 触发（实际） | 主要作业 | 产物/证据 | 对 Phase A 是否适用 |
|---|---|---|---|---|
| `ci.yml`（Quick checks） | push/PR，路径 `Cargo.*`、`crates/**`、`tools/**`、`gates.json`；push 分支硬编码 `main` 等 4 个（`ci.yml:5`） | Locked preflight、rustfmt（仅上传 patch，不判失败）、Rust checks（ubuntu+windows）、tools/gates 与 tools/release 单测 + `production_promotion.py --self-test` | `rustfmt-patch` 等 | 仅当改动代码/工具时 |
| `rust-tls.yml`（Integration） | PR：路径逐个列出（`rust-tls.yml:36-61`）；信任 Next PR 跑完整作业，其他 PR 仍只跑 `openssl-rust-mtls`（见 §3.3）；push：分支列表原样保留（`rust-tls.yml:11`） | `acceptance-scope`（资格）、`openssl-rust-mtls` 构建+单测+真实 TUN/WSS 回退；`functional-netns` 6 用例（public_dns/private_dns/pool_cutover/dns_replicas/mesh/multi_active）；`serial-performance`；`mandatory-acceptance` | `rust-tls-<run_id>`、`rust-tls-runtime-…`、`rust-tls-functional-<case>-…`、`rust-tls-performance-…` | 否（纯文档不触发） |
| `performance.yml`（Network delay） | `workflow_run`：`rust-tls` 在 `main` 上成功完成后自动（`performance.yml:4-7`）；手动需合法 `source_run_id` | 4 档 netem（50/0%、200/0.1%、400/1%、200/3%）、routing/MTU 1280+1500、可选 8MiB vs 64MiB 诊断 | `netem-…`、`routing-matrix-…`、`window-diagnostic-…` | 否 |
| `pre10-perfgate.yml`（strict 500） | push 仅 `test/pre10-perfgate`；**PR 到 `main`**；手动可给 `candidate_sha` | `contract`（工具单测）+ `gate`（16 格 ×3 交替 GSO，独立 nginx WSS 代理）+ `required` | `pre10-perfgate-…`，摘要含 CPU 与 500 Mbps | 否 |
| `release-promotion-gate.yml` | 仅手动，且必须从 `main` 派发 | 精确提交证据 + 离线双签名 bundle + 独立 verifier；**从不发布** | `production-gate-ledger-…`、`production-promotion-report-…` | 否 |
| `publish-prerelease.yml` | 仅手动，输入 `tag` | `validate-tag`→五平台 build/test→容器兼容→OpenWrt→pq768→`publish` | GitHub Release + `release-manifest.json` 提交到 `release` 分支 | 否 |
| `dependencies.yml` | push（所有分支）、PR、每日 04:31 cron、手动 | RustSec + 原生 OpenSSL 通告/构建固定项 | `dependency-audit-…` | 分支 push 会跑（唯一无路径过滤者） |
| `linux-system.yml` | push、PR、手动，三者均**空过滤**：所有分支、所有 PR（含纯文档改动）都会跑（`linux-system.yml:12-15`） | 真实 Linux TUN 设备测试 | 作业日志 | 会跑，但与文档无关 |
| `platforms.yml` / `openwrt.yml` | push 仅 `main`、`work/v111-handoff`（+路径）；无 PR | 五平台构建/容器/开发 bundle；OpenWrt 静态 daemon | `boreas-development-*`、`boreas-openwrt-*` | 否 |
| `native-device.yml` | push（`crates/boreas-tun/**` 等路径）+手动；无 PR | Windows wintun / macOS utun 真设备 | 设备 marker | 否 |
| `interop.yml`、`sandbox-diagnostics.yml`、`deploy.yml`、`wss-fallback.yml` | 各自窄路径 push/PR | 向量互操作、沙箱审计、部署脚本、WSS 回退 | 各自日志 | 否 |
| `single-core-diagnostics`、`pre10-failover/pacing/retransmit/syscalls/tun-*`、`transport-boundary`、`crypto-poc`、`ws-redirect`、`node-v3-*`、`owner-backpressure` | 固定分支名 push 或仅手动 | 专项诊断/历史分支 | — | 否，且**不应**为本阶段手动派发 |

## 3. 触发链、merge SHA 与 PR 前置验收（已接线）

### 3.1 关键事实：`refs/pull/N/merge` 是测试用合成提交，不是落地提交

- `[事实]` `pull_request` 事件里 `github.sha` 指向 GitHub 为 `refs/pull/N/merge`
  生成的**测试合并提交**。它把当时 PR 的 base 与 head 合并起来，用来在合并前跑 CI。
- `[事实]` 这个合成提交**不会**原样成为 `main` 上的提交。即使仓库选择 “Create a merge
  commit”，真正合并时 GitHub 也会新建一个合并提交；提交者、提交时间、提交信息等元数据
  不同，SHA 通常不同。squash / rebase 更不可能相同（squash 的树通常等于 head 的树，
  而不是测试合并的树）。
- `[结论]` 因此不能承诺“PR 测过的 SHA 直接落地”，也不能用 SHA 相等来绑定 PR 证据。
  正确的绑定对象是**树内容 + base/head 双重不变**，并且 `main` 上必须重新验收。

### 3.2 现状（工作流已改动，见 §3.3）

| 事件 | `github.sha` | 实际运行 | 真实设备/性能验收 |
|---|---|---|---|
| push 到 `work/boreas-next` | 该提交 | `dependencies.yml`、`linux-system.yml` 及路径命中作业 | 否。`ci.yml`/`rust-tls.yml`/`platforms.yml`/`openwrt.yml` 的分支列表不含它 |
| PR → `main`（`work/boreas-next`，同仓库，非草稿） | **测试合并提交** | `ci.yml`、`rust-tls.yml` 的构建/单测 + **6 个功能用例 + delayed/WSS/Direct/GSO 串行 + mandatory**、`pre10-perfgate`（16 格 500 Mbps）、`dependencies.yml`、`linux-system.yml` | **是**（本次接线新增） |
| PR → `main`（其他来源） | 测试合并提交 | 与改动前相同：构建/单测 + `pre10-perfgate`，功能/串行/mandatory 仍跳过 | 否（刻意不扩大成本） |
| 合并 → `main` push | 落地提交 | 全量（同前）+ `platforms.yml` + `openwrt.yml` + `performance.yml` | 是，作为**发布前必要**的再次验收 |
| 预发行 | 分支 tip | 人工 `publish-prerelease.yml` | 否（发布作业自述不跑真实吞吐/netns，`publish-prerelease.yml:739`） |
| 生产晋升 | `main` 派发 SHA | 人工 `release-promotion-gate.yml` | 只核对已有证据与离线签名 |

### 3.3 已实现的接线（`.github/workflows/rust-tls.yml`）

设计原则：**不改任何既有分支列表、既有 `pre10` 门或发布路径**；只新增一个共享资格判断，
并在需要扩大的门里把“PR 例外”并进原有的 ref/事件子句。这样其它事件的真值与改动前逐位相同。

1. **触发**：`on.pull_request.types` 保留 `opened`/`synchronize`/`reopened`，增加
   `ready_for_review`。**没有**给 `pull_request` 增加 `branches` 限制，避免消除既有触发；
   `push.branches` 原样保留，`workflow_dispatch` 保留。

2. **共享资格**：新增作业 `acceptance-scope`（约 10 秒，无编译）。它输出 `next_pr`
   （`true`/`false`）与 `detail`，条件全部为静态事实判断：
   `github.event_name == 'pull_request'`、`base.ref == 'main'`、
   `head_ref == 'work/boreas-next'`、`head.repo.full_name == github.repository`、
   `draft == false`、仓库为本仓库。任一不满足即为 `false`，并在
   `GITHUB_STEP_SUMMARY` 打印 `acceptance_scope_next_pr` 与原因。
   这是**刻意的窄门**：只扩本次专用分支；等 Next 独立夹具落地后，可用路径/标签等
   不可变判据替换，但必须单独评审，不在功能 PR 里顺手放宽。

3. **生产者**：`openssl-rust-mtls` 增加 `needs: acceptance-scope`；两类验收制品的
   生成步骤在原有前置条件内加入 `needs.acceptance-scope.outputs.next_pr == 'true' ||`
   原有 ref 子句：
   - `acceptance_binary`（hop-node 二进制）原本就无 ref 门，PR 直接可用；
   - `mesh_build`（mesh 可执行文件）与 `acceptance_package`（OpenSSL runtime）原本只在
     既有分支生成，现在也对信任 PR 生成。
   消费者仍只用**本次 run** 的 `artifact-ids` 下载，没有任何跨 run/跨 PR 复用。

4. **消费者与矩阵**：`functional-netns`、`serial-performance` 的 `needs` 增加
   `acceptance-scope`；两者的 job `if` 在既有“前置条件 && (原有 ref 子句)”里把原 ref
   子句替换为“(原有 ref 子句) || next_pr”。`functional-netns` 的 matrix 表达式在
   原有备选链最前面插入 `next_pr && '["public_dns","private_dns","pool_cutover",
   "dns_replicas","mesh","multi_active"]'`，使信任 PR 真的跑满 6 个用例，而不是退化成
   默认的 `private_dns`。非信任 PR 的最后一项仍是原来的 `["private_dns"]`。

5. **步骤级条件**：`serial-performance` 里各自带 ref 列表的步骤必须逐一放开，否则会出现
   “作业绿但没测”：
   - `Record performance runner`：原列表内加 `|| next_pr`；
   - `candidate_delayed`（三样本 200 ms / 0.1%）：原“事件 && ref”整体与 `next_pr` 取或；
   - `acceptance_gso`：新增 `(next_pr && gigabit 已跑)` 这一支，原有
     `test/v111-tcpv4-gso` 与 main 分支语义不变。
   `candidate_gigabit`/`candidate_direct` 依赖前一步 outcome，不需要 ref 条件，因此信任
   PR 会自动跑 WSS 500 Mbps、Direct 500 Mbps。

6. **mandatory 汇总**：`needs` 增加 `acceptance-scope`；作业 `if` 增加 `next_pr` 支；
   `serial-performance` 输出新增 `direct`，汇总枚举从
   `FUNCTIONAL DELAYED GIGABIT GSO PERFORMANCE` 改为
   `FUNCTIONAL DELAYED GIGABIT DIRECT GSO PERFORMANCE`，任何一项不是 `success`
   （含 `skipped`、失败、空值）都会让作业失败。摘要固定打印
   `tested_sha`、`next_pr`/`detail`、PR 号与 base SHA，便于人工核对。

7. **合并时的证据绑定（不依赖 SHA 相等）**：
   - PR 验收记录：`tested_merge_sha`（PR run 的 `github.sha`）、其 tree
     （`git rev-parse <sha>^{tree}`）、`base_sha`、`head_sha`、run id、job 名、`DIRECT`
     等各项 outcome。
   - 合并前重新确认 PR 仍指向同一 base/head（无新 push、base 未前进）；用 API 合并时
     必须带 `sha=<expected_head_sha>`，让服务端在 head 变化时拒绝（409），而不是盲目合并。
   - 合并后核对：落地提交的 tree 与 `tested_merge_sha` 的 tree 相等
     （`git rev-parse <landed>^{tree}` 与前者一致，`git diff --stat` 为空），且
     `base_sha` 未移动。满足才可认为“测过的树就是落地的树”。
   - `main` 上必须重新跑同一套验收（`mandatory-acceptance` 等）作为**发布必要**证据；
     不承诺 PR run 的 SHA 或结果可直接沿用。任何 base/head 变动、force-push、squash/rebase
     都会让 PR 证据失效，必须重跑。

8. **不在本次范围**：netem 4 档与 routing/MTU 不并入 PR（`performance.yml` 继续只在
   main 成功后自动跑，`workflow_run.branches: [main]` 不会因 PR 触发）；Next 独立夹具
   （多 Core、共享组、撤销传播等）尚未接入 rust-tls，必须由后续提交在**合并前**接入并通过 PR，
   不能等到合并后在 main 上补测；CPU 只保留 `lscpu` 记录，不做机型分类或阈值分支。

### 3.4 PR 门（按作业名核对，不只看整体绿色）

`acceptance-scope`（确认 `next_pr=true`）、`Locked dependency preflight`、
`Rust checks (ubuntu-latest)`、`Rust checks (windows-latest)`、
`Real Linux tunnel with the pinned OpenSSL security snapshot`、
`Functional netns / public_dns|private_dns|pool_cutover|dns_replicas|mesh|multi_active`、
`Isolated serial netns performance`、`Mandatory real-device acceptance`、
`Pre10 performance merge gate`、`Locked RustSec CVE gate`、`Real Linux TUN integration (Ubuntu)`。

`[事实]` 现有 6 个 functional 用例与串行性能脚本是**当前实现（v3 夹具）**的验收，不是
Next 新架构的功能证明。它们在本 PR 上通过只说明“没有破坏既有行为”；Next 的 v4 验收
必须在合并前用新夹具跑通（见 §5 的 `需新建` 项），届时把结果追加到同一 `mandatory` 门，
而不是用 v3 的结果替代。

## 4. 自动必需 / 手动诊断 / 重复

| 分类 | 项目 | 依据 |
|---|---|---|
| 自动必需（PR，现状） | `ci.yml` 的 `Locked dependency preflight` 与两个 `Rust checks`（`Apply stable rustfmt` 只上传 patch，从不判失败，不能算门）；`pre10-perfgate` 的 `Pre10 performance merge gate`；`rust-tls` 的 `openssl-rust-mtls`；`dependencies.yml` 的 RustSec | 当前实际触发链，见 §2 |
| 自动必需（PR，仅信任 Next PR） | `acceptance-scope` 判定 `next_pr=true` 后，`functional-netns` 6 用例、`serial-performance`、`mandatory-acceptance` 在测试合并提交上运行；其他 PR 不扩大 | 已实现，见 §3.3；netem/routing 仍只在 `main` 后自动 |
| 落地回归（`main`，接线后） | 同一套作业在落地提交上再跑一次作回归确认；`performance.yml` netem+routing 自动 | 不得据此替代 PR 验收，也不得为同一 SHA 手动补派 |
| 手动、非必需 | `window-diagnostic`（8MiB vs 64MiB）、单电路首秒多流诊断、`crypto-poc`、`ws-redirect`、`single-core-diagnostics`、`owner-backpressure`、`transport-boundary`、`pre10-retransmit/syscalls/pacing/tun-*` | 诊断性质；失败不得被写成通过，也不替代正式门 |
| 手动、发布前必需 | `publish-prerelease`（发 `-pre.N`）；`release-promotion-gate`（生产晋升，当前因缺账本必然失败） | 发布动作只能人工 |
| 重复（不必手动再跑） | ① `200 ms / 0.1%` 同时由 `serial-performance`（3×8MiB，3 Mbps 下限）和 `performance.yml`（64MiB，3 Mbps）测；② 500 Mbps 同时由 `pre10-perfgate`（16 格）与 `rust-tls` 的 gigabit/direct/GSO 测；③ `platforms.yml` 与 `publish-prerelease.build-test` 是同一五平台矩阵、同一 `package.py`/静态链接/功能 smoke；④ `openwrt.yml` 与发布里的 OpenWrt 作业；⑤ `wss-fallback.yml` 与 `rust-tls` 的 WSS 回退步骤；⑥ `pre10-perfgate.contract` 与 `ci.yml` 的 tools/release 单测 | 读 `on:`/步骤与脚本调用得出 |

`[建议]` 去重原则：合并前的吞吐结论以 `pre10-perfgate` 为准，不再为同一候选手动补派
`rust-tls`；合并后的 netem/routing 由 `performance.yml` 自动执行，不人工重跑；发布制品以
`publish-prerelease` 当次构建为准（它本来就重新构建），**不要**为了“确认”再手动派发
`platforms.yml`/`openwrt.yml`，那只会产生第二份候选制品和两套互不对应的哈希。
真实设备的性能/多节点证据不得由发布作业代跑（发布作业自述“未运行真实吞吐与 netns 验收”，
`publish-prerelease.yml:739`）。

## 5. 本次严格逐项 CI 矩阵

说明：`阶段` 的 `PR` 指本次接线后、合并前必须通过；`main` 指合并后回归；`诊断` 表示只作
证据补充、不参与放行。`状态` 中 `需改造` 表示夹具存在但绑定**当前实现**的入口/端口语义
（`netns_daemon_smoke.sh` 目前按当前 CLI 与端口语义驱动），`需新建` 表示仓库中没有夹具，
`未运行` 表示没有任何该候选的实测记录。

`[事实]` 术语边界：本文出现的 `pre10-*` 只是现存工作流/工具名，不是 Next 的验收版本；
“当前实现”指基线代码。现有夹具只证明当前实现的行为，改造后必须用 Next 二进制重新建立
基线；当前实现、`pre10-*` 或 `v0.1.0-pre.17` 的任何数字都不得合并进 Next 的验收统计。

### 5.1 功能

| ID | 场景（对应 §16） | 阶段 | 承担者 | 状态 |
|---|---|---|---|---|
| F1 | 仅 Direct：全部节点流程 | PR + main | `netns_daemon_smoke.sh`（`BOREAS_NETNS_TRANSPORT=direct`） | 需改造（绑定当前实现的入口/端口语义） |
| F2 | 仅 WSS：全部节点流程 | PR + main | 同上（`cdn-wss`） | 需改造 |
| F3 | 双入口同能力、无额外端口 | main | 需新增“端口审计”断言（`ss -ltnp` 白名单） | 需新建 |
| F4 | Edge–Core 与 Core–Core 同实现 | main | `mesh_run_netns`（4 进程） | 需改造 |
| F5 | 单文件 Edge 手工配置接入 | main | 需新增（`boreas <config>` 单文件） | 需新建 |
| F6 | 一键邀请与手工配置逐字节同构 | main | 需新增（生成的 TOML 与手工 TOML diff） | 需新建 |
| F7 | Core 单文件启动（Direct/WSS/双入口） | main | 需新增 | 需新建 |
| F8 | 单文件拆目录再合并：规范哈希相同、行为一致 | main | 需新增（`config digest` 对比 + 两次启动） | 需新建 |
| F9 | `config check/show --redacted/digest` 同逻辑 | PR | 需新增 | 需新建 |
| F10 | 静态 Edge 与动态 Edge 差异仅一行 `address` | main | 需新增（TOML 行级 diff） | 需新建 |
| F11 | 正常 WSS 路径与 TLS 站点：公开静态内容按预期返回、证书与站点行为正确，且不破坏正常节点发现与重连 | main | 现有 WSS 站点/回退夹具 | 需改造 |
| F12 | 关闭/重启/GOAWAY 后无泄漏 worker、地址、路由 | main | 需新增（`ip -d link`、`tc`、`/proc` 对比快照） | 需新建 |

### 5.2 负面（fail-closed）

| ID | 场景 | 阶段 | 承担者 | 状态 |
|---|---|---|---|---|
| N1 | 匿名流不能升级为设备/组身份，不读私有目录 | PR | 需新增 | 需新建 |
| N2 | 匿名洪泛不耗尽认证/业务保留配额 | main | 需新增（配额压力夹具） | 需新建 |
| N3 | 单流零窗口/慢流/反复 RST 不阻塞其他流 | main | 需新增 | 需新建 |
| N4 | 旧 Session/随机数/密文/Attachment/租约重放被拒 | PR | 需新增（重放夹具） | 需新建 |
| N5 | 越权 Core、伪造 Core 的 REVOKE 被拒 | PR | 需新增 | 需新建 |
| N6 | 重复/乱序/旧序号/同序号冲突的撤销按规则处理 | PR | 需新增 | 需新建 |
| N7 | 动态关闭时 ALLOCATE/RENEW 被拒且静态不受影响 | main | 需改造（现有 pool/lease 夹具） | 需改造 |
| N8 | 邀请并发竞争不超额；到期/撤销/耗尽被拒；超时/崩溃/重启/响应丢失/磁盘满不虚报 | main | 需新增 | 需新建 |
| N9 | WSS 失败不降级到未授权 Direct | PR | `wss-fallback.yml`、`rust-tls` WSS 回退 | 需改造（当前实现夹具） |
| N10 | 分片重复字段/重复表/非法扩展/未知字段/缺失/隐藏/备份/递归 include 被拒 | PR | 需新增 | 需新建 |
| N11 | 软链、非普通文件、不安全权限/属主/祖先目录被拒；脱敏输出不含密钥 | PR | 需新增 | 需新建 |
| N12 | 未授权远端网段即使手工加路由也不通；退出只清理自己的对象 | main | `netns_routing_matrix.sh` | 需改造 |

### 5.3 多节点

| ID | 场景 | 阶段 | 承担者 | 状态 |
|---|---|---|---|---|
| M1 | 多 Core 分池/分区/重启后无地址双占有 | main | 需新增（3+ Core 地址夹具） | 需新建 |
| M2 | 租约到期/释放/隔离期/重用顺序 | main | 需改造 | 需改造 |
| M3 | 共享组 N 客户端并发：不同 Session/地址/E2E，互不影响，不能互相伪造 | main | 需新增（现有 `multi_active` 只覆盖多电路，不是共享组） | 需新建 |
| M4 | 任一 Core 撤销其他 home/接入 Core 的 Edge | main | 需新增（跨 Core 撤销夹具） | 需新建 |
| M5 | 撤销传播延迟分布：本地执行与网络等待分开报告 | main | 需新增（事件时间戳 + p50/p99/max） | 需新建 |
| M6 | 满载/控制排队/慢流下 REVOKE 仍优先执行 | main | 需新增（与 P5 共用夹具） | 需新建 |
| M7 | Core 离线再恢复先同步撤销，不被撤销 Edge 借旧配置接入 | main | 需新增 | 需新建 |
| M8 | 管理输出逐 Core 显示 ACK，离线标未确认 | PR | 需新增（CLI 输出断言） | 需新建 |

### 5.4 性能与完整性

| ID | 场景 | 阶段 | 承担者 | 现有证据 |
|---|---|---|---|---|
| P1 | 低延迟双向 500 Mbps（WSS） | PR + main | `pre10_perf_gate.py`、`serial-performance` | `[实测]` 基线及更早提交：独立 WSS 690–806 Mbps（`pre10-validation.md:35`，源 `489e040`）；`node-owner-performance-2026-12-06.md:53` 的 1555–1852 Mbps 属另一批提交。**都不是 Next 候选证据，不可移植** |
| P2 | Direct 双向 500 Mbps | PR + main | 同上 + `candidate_direct` | `[实测]` 同上，Direct 1138–1266 Mbps 属基线及更早提交；Next `[未运行]` |
| P3 | GSO 开/关交替 500 Mbps（仅性能开关） | PR + main | `serial-performance` 的 `acceptance_gso` | `[实测]` 仅基线及更早提交；Next `[未运行]` |
| P4 | netem 50/200/400 ms 与 0.1%/1%/3% 丢包下限 3/3/1/0.5 Mbps | main | `performance.yml` | `[事实]` 门槛来自 `performance.yml:81-105`；新版 `[未运行]` |
| P5 | 满载时控制/续租/地址事务在预算内；REVOKE 端到端 p99 | main | 需新增 | `[未运行]`；阈值必须先由 A9 预算表给出 |
| P6 | 完整性：双向字节数与 SHA-256 一致（始终保留，不可为提速省略） | PR + main | `netns_overlay_perf.py` 的逐流 SHA 校验 | 需改造复用 |
| P7 | 首秒/短长传输对比 | 诊断 | 现有 `window-diagnostic` | 需改造复用，**不得**替代 P1–P4 |

`[事实]` 证据规则：`skipped` 不算通过（`docs/engineering/ci-workflows.md:15`）；同一候选的
制品必须能追到 run id + SHA；`[事实]` 基线提交 `8bde51f` 的提交信息带 `[skip ci]`，
因此该提交的 push 不会产生 main 侧工作流证据——`v0.1.0-pre.17` 的制品只能由当时的发布
run 自证，不能反推为“CI 已验证”。后续提交禁止用 `[skip ci]` 关闭必需验收。

## 6. 性能阈值与 EPYC 7003

### 6.1 事实

- `[事实]` 所有正式档位统一 500 decimal Mbps：`rust-tls.yml:1314`（延迟档下限 3）、
  `1335/1364/1384/1426`（500）、`tools/release/pre10_perf_common.py:12`（16 格中位数）。
  每方向独立判定（`tools/release/netns_daemon_smoke.sh:1762-1765`）。
- `[事实]` 严格门明确写有“无 CPU 型号豁免、1000 Mbps 既非必需也非承诺”
  （`docs/engineering/pre10-performance-merge-gate.md:28-29`）。
- `[事实]` 阈值在 pre10 摘要里透明可见：`pre10_perf_report.py:9` 打印“500 Mbps…”，
  `:13` 打印 `host.json` 的 CPU 型号；`summary.json` 同时记录 `floor_mbps`
  （`pre10_perf_common.py:198`）。`[事实]` `rust-tls` 的 `serial-performance` 摘要**没有**
  这两项，只有 `mandatory-acceptance` 的作业结果列表（`rust-tls.yml:1463-1495`）。
- `[事实]` 现有 runner 机型证据是 **EPYC 9V74（Genoa）**，不是 7003；
  仓库内无任何 7003 机型或 7003 吞吐记录（全仓 `EPYC` 检索仅命中 9V74 与说明文字）。
- `[事实]` GitHub 托管 runner 只能按标签（`ubuntu-24.04` 等）选择，无法指定 CPU 型号，
  因此“只在可靠的 7003 上改阈值”在调度层不可控，只能做事后标注。

### 6.2 结论

`[事实]` “仅对可靠识别到的 EPYC 7003 以约 500 Mbps 为可接受阈值”这一要求**当前已满足**：
现有门槛就是 500，7003 跑到 500 即通过，499.999 仍失败，且与机型无关。
`[建议]` 因此 **不新增任何阈值分支，也不做机型分类**。本次实际改动只有透明性相关的一处：

1. CPU 只保留“Record performance runner”步骤原有的 `lscpu`/`uname` 原始输出
   （`rust-tls.yml:1292-1304`，写入 `rust-tls-perf-environment.txt` 制品）。
   不解析型号、不输出 `runner_cpu_class`、不按 7003/9004 分支——避免把不可验证的字符串
   变成放行依据。
2. `BOREAS_MIN_THROUGHPUT_MBPS` 的实际取值目前仍只出现在失败信息里
   （`netns_daemon_smoke.sh:1762-1765`）；若要写进摘要，是独立的小改动，本次未做。
3. `DIRECT` 已显式化：`serial-performance` 输出 `direct`，`mandatory-acceptance` 枚举
   为 FUNCTIONAL/DELAYED/GIGABIT/DIRECT/GSO/PERFORMANCE，任一不是 `success`（含
   `skipped`）即失败；摘要打印 `tested_sha`、`next_pr`/原因、PR 号与 base SHA
   （`rust-tls.yml:1463-1495`）。

`[建议]` 明令禁止的做法：用 `lscpu` 的型号字符串分支来放宽门槛；把 `unknown` 当成 7003；
把 500 改成“机型命中时 500、否则 1000”却不写入摘要与账本；用一次 600 Mbps 的结果推断
7003 的稳态能力。若将来确有 7003 runner 实测低于 500，正确做法是补测并给出**按 profile
的、有证据的**下限调整，同时在摘要与账本里同时显示型号与门槛，而不是字符串自动放宽。

## 7. 发布路径核对

### 7.1 预发行（`publish-prerelease.yml`）

- `[事实]` 输入只有 `tag`，规则 `^v[0-9]+\.[0-9]+\.[0-9]+$`（stable）或
  `^v[0-9]+\.[0-9]+\.[0-9]+-pre\.[1-9][0-9]*$`（prerelease）（`publish-prerelease.yml:49-56`）。
  这是“版本规则”的第一处来源。
- `[事实]` 制品版本来自各平台 `[package] version`（`tools/release/package.py:49-68`），
  `make_index.py:131-133` 要求五个平台版本一致；第二处来源。
- `[事实]` **没有**任何步骤校验 `tag` 与 `Cargo.toml` 版本相同，也没有校验 tag 目标提交
  是否通过过验收。因此“tag 与版本一致”“tag 指向已验收 SHA”必须人工核对；
  `[建议]` 若要自动化，应作为独立评审改动加入，不塞进功能 PR。
- `[事实]` 发布只用 `github.token`、`permissions: contents: write`，无 Secrets；
  会向 `release` 分支推送 manifest 提交（`publish-prerelease.yml:774-780`），
  已存在的 tag 直接拒绝（`:722-725`）。
- `[事实]` 发布作业自述不跑真实吞吐与 netns 验收（`:739`），五平台与 pq768 制品是在本
  run 内重新构建的。`[建议]` 不要把发布 run 的制品当成“被验收过的字节”：
  验收证据属于合并 SHA，制品属于发布 run；两者都要记录，不能混引。

### 7.2 生产晋升（`release-promotion-gate.yml`）

- `[事实]` 依赖：`main` 上派发、`production-promotion` Environment、三个仓库 Variables
  （ReleaseRoot 摘要、verifier URL 与摘要）、一个包含离线双签名 bundle 的 run/artifact。
  没有 Secrets，也没有 ReleaseRoot 私钥进入 CI。
- `[事实]` 账本路径固定为 `docs/engineering/release-evidence/gates.json`
  （`tools/release/promotion_ledger.py:8`），且必须是候选的后代、位于受信 `main` 的一级父历史、
  相对其父提交新增或修改；当前该文件不存在，所以该门**今天不可能通过**。
- `[事实]` 账本策略要求 24 个 gate 全部 `accepted`、每个证据绑定同一 commit、含不可变
  Actions run URL、报告 SHA-256、评审人、UTC 时间，以及五平台的原生功能/真实包 I/O/
  静态链接证据（`tools/gates/verify.py:14-124`）。`docs/engineering/gates.json` 仍是全开、
  `production_approved: false`（该文件被 `ci.yml:12` 当输入，不能为了让门变绿而改状态）。
- `[事实]` `[建议]` 生产打包/签名/verifier 的产生流程不在本仓库工作流中；bundle 由谁、
  在何处生成必须在离线流程文档里明确，属于待核查项，不能由 CI 推断。

### 7.3 pre17 资产证据隔离

`[事实]` `v0.1.0-pre.17` 的 tag 目标就是基线 `8bde51f`。该提交之前/当时的运行
（含 `[实测]` 的吞吐数字）只能证明 `8bde51f` 及其前序提交，**不能**作为新架构候选的
闸门证据；新版候选需要自己的 SHA、run id、制品哈希与配置。`[建议]` 验收记录模板必须包含：
`tested_merge_sha`、其 tree SHA、`base_sha`、`head_sha`、`landed_sha` 与其 tree SHA、
`run_id`、`job_name`、`conclusion`、`artifact`、`binary_sha256`、`threshold`、
`reviewer`、`recorded_at`；缺任一项即视为未运行。

## 8. 明确不做的事

- 本次只在批准范围内修改 `.github/workflows/rust-tls.yml` 的验收接线；不修改
  `publish-prerelease.yml`/`release-promotion-gate.yml` 的输入、权限、签名或 Secrets 语义；
  不改变 `contents: write`、不加新 token。
- 不全局使用 `[skip ci]`；不以 `paths` 过滤“省掉”必需验收；不以 `skipped`、取消、
  仓库不匹配导致的条件跳过当作通过。
- 不为同一候选重复构建第二套制品（不手动补派 `platforms.yml`/`openwrt.yml`/`rust-tls`）。
- 不按机型字符串猜测来判定 CI 成功；不把“未运行”写成“通过”；不把 pre17 或更早运行
  移植到新候选。
- 不在本阶段改动 `docs/engineering/gates.json` 的状态或 `production_approved`。

## 9. 待核查项

1. `[待核查]` 仓库 Variables `BOREAS_RELEASE_ROOT_SHA256`、`BOREAS_PROMOTION_VERIFIER_URL`、
   `BOREAS_PROMOTION_VERIFIER_SHA256` 是否已配置，`production-promotion` Environment 是否
   存在并要求独立评审——仓库文件无法证明。
2. `[待核查]` 离线签名 bundle 的实际产出流程与保管人；本仓库无对应工作流。
3. `[待核查]` 新 crate 目录名与 `rust-tls.yml` 路径列表的对应关系；当前列表是显式枚举，
   新建 `crates/boreas-*` 不会自动进入真实设备验收。
4. `[待核查]` 当前实现的端口/入口夹具（`netns_daemon_smoke.sh` 等）在 Phase C 删除当前
   实现的旧入口后如何迁移：需要一次显式的夹具改造与基线重测，不能假定“参数不变”。
5. `[待核查]` 文档漂移：`docs/engineering/ci-workflows.md:21` 与
   `docs/engineering/pre10-performance-merge-gate.md:46` 仍写“4.1.1-dev 快照/受审提交
   `941390a`”，而当前工作流使用官方 4.1.1 与摘要
   `cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62`
   （`rust-tls.yml:79-83`、`publish-prerelease.yml:28-31`）。版本叙事有冲突，但不影响
   当前阈值；修正需单独评审。
6. `[待核查]` `docs/engineering/platform-release-gates.md:4-6` 仍称“CLI 没有 daemon/TLS/TUN/
   数据面”，与现有 `rust-tls` 的真实设备作业不一致；该文件不应被当作阈值或验收依据。
7. `[待核查]` `performance.yml` 的 matrix 里 `rate` 维度恒为 `unlimited`（`:76-105`），
   标题仍显示 `rate`；这是命名冗余，不代表已做限速档。
8. `[待核查]` 合并动作必须由人/脚本用 API `PUT .../pulls/{n}/merge` 并带
   `sha=<expected_head_sha>`（head 变化时服务端拒绝），且仓库需启用
   “Require branches to be up to date”。仓库设置无法从工作树证明；若实际用 squash 或
   rebase，落地树与测试合并树不同，PR 证据只能作 pre-check，必须在 `main` 重新验收。
