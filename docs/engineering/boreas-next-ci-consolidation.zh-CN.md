# Boreas v4 CI 合并、去重与发布链静态审计（历史，文件名保留 boreas-next 前缀）

> **过时校正（2026-12-19 清理）：** 本审计基线是 `work/boreas-next@4344275`（2026-12-06）。当前树已删除
> `crypto-poc.yml`、`node-v3-runtime.yml`，并把 `rust-tls.yml` 的 `serial-performance` job 与
> `next-core-mesh.yml` / `pre10-perfgate.yml` 一并合并为 `performance.yml`（`source`/`routing`/`required`）
> 与 `perf-gate.yml`（`Performance gate / strict 500 Mbps merge gate`）。本页下文凡出现
> `serial-performance`、`node-v3-runtime`、`crypto-poc`、`Integration / Encrypted tunnel` 显示名、
> `performance.yml` 的 `netem`/`window-diagnostic` job、`docs/engineering/node-v3-acceptance.md`
> 引用，均应按当前 `.github/workflows/*.yml` 的实际 `name:` 与 job id 阅读，不得再派发已删 workflow。
>
> 状态：只读审计，不是验收通过记录。基线为本工作区 `work/boreas-next` 的
> `4344275ab281387600beb82ee22460e459672486`（2026-12-06）。本文只读取
> `.github/workflows/`、`tools/` 与既有文档；**没有**运行 workflow、没有编译 Rust
> （包括 `cargo check`/`test`/`clippy`/`rustc --emit=metadata`）、没有联网、没有修改
> YAML/源码/Git、没有触发 CI。
>
> 证据标记：`[事实]` 为文件静态可读；`[建议]` 为需另行评审的改动；`[待核查]` 为
> 仓库文件无法证明、必须由 GitHub 设置或运行证据确认的事项。本文**不写 runner 实测
> 耗时**：仓库没有可引用的计时证据，所有“串/并行”都是静态 DAG 计数，不是分钟数。

## 0. 结论摘要

1. `[事实]` 这 10 个 workflow 中，真正可以“合并运行”的重复很少；重复主要是
   **同一 OpenSSL 配置被多个 workflow 从零构建**、**同一 workspace 被多个作业从零
   编译**，以及**同一矩阵/脚本定义被复制**。删掉一个真实设备或独立签名的作业会削弱
   证据，不属于去重。
2. `[事实]` 已存在且应继续作为“唯一已验候选制品”的是 `rust-tls` 的
   `boreas-hop-node-linux-x86_64-<run_id>`（内含 glibc 与 static musl pq768 两个二进制、
   `SHA256SUMS`、`README-DEVELOPMENT.txt`），以及同 run 的 `rust-tls-runtime-<run>-<attempt>`。
   6 个 `functional-netns` 用例和 `serial-performance` 用 **artifact-id** 在同一 run
   并行复用；`performance.yml` 与 `deploy.yml` 用 **run-id + 精确 SHA 校验**跨 run 复用。
   这就是“并行 netns 功能/延迟”的安全边界，不应再为同一候选重建第二份二进制。
3. `[事实]` `workflow_run` 只有一处按 **workflow 显示名**触发：`performance.yml:4-7`
   监听 `'Integration / Encrypted tunnel, failover and throughput'`。另有按**文件路径**
   的校验：`performance.yml:61` 与 `deploy.yml:106` 都要求
   `.github/workflows/rust-tls.yml`。因此重命名 `rust-tls` 的显示名只影响一处触发器，
   重命名文件会影响两处校验与自身 `paths` 列表；二者都必须原子同步。
4. `[事实]` `publish-prerelease.yml:17-18` 在 workflow 级授予 `contents: write`，而
   `build-test`/`openwrt`/`pq768-linux` 会在该 token 作用域下编译/测试仓库代码；同时
   这些 checkout 多数没有 `persist-credentials: false`。这是本次审计中**最高收益的
   安全改动**：把写权限收窄到只执行组装与发布的 `publish` job。
5. `[事实]` 4 个受审 workflow 仍有 **36 处浮动作引用**（`@v7`/`@v8`/`@stable`），
   尽管 `tools/dependencies/action-pins.json` 已记录精确 reviewed commit，且
   `check-action-pins.py` 明确把“还债”视为允许方向。发布/晋升路径尤其不应运行未固定
   的 action 代码。
6. `[事实]` `pre10-perfgate` 的 16 格 500 Mbps 门是**单进程、固定顺序**：
   `pre10_perf_gate.py:126-129` 要求 trial 顺序严格为 transport→repetition→gso，
   `:196` 要求恰好 16 格，`:57-60` 只记录一次 host conditions。把它拆成并行 job 会
   改变门的语义，不是安全的“并行优化”。
7. `[事实]` `serial-performance` 在同一 runner 上顺序跑 delayed/gigabit/direct/GSO
   共 13 次 fixture（失败后另有 1 次诊断）；其注释明确独立样本仍共享 CPU/带宽
   （`rust-tls.yml:1348-1350`）。保持串行是 500 Mbps 下限与单机证据可解释性的要求。
8. `[事实]` `performance.yml` 没有终态 `required` job：当 `workflow_run` 的前置
   `rust-tls` 失败时，`source`/`netem`/`routing` 可为 skipped，整个 workflow 也可能
   以 skipped 结束；它不是必检项，容易被当成“没红就是绿”。这与
   `docs/engineering/ci-workflows.md:15` 的“skipped 不算通过”冲突，建议补一个
   `if: always()` 的终态门。
9. `[事实]` 仓库中没有 `max-flash`/`flash` 字面标识；无法把它映射到某个 job 或
   artifact。本文按用户语义执行：任何去重都不得让同一候选/同一 SHA 被发布或平台
   验收再跑一遍，尤其不要用“重跑 `platforms.yml`/`openwrt.yml`”去确认
   `publish-prerelease` 的制品。
10. `[建议]` 最高收益的安全包是：**固定 36 处浮动作引用**、**把发布写 token 收窄到
    `publish` job**、**给 `performance.yml` 加终态门并绑定 artifact 的 source SHA**。
    这三项都不改触发、不改 500 下限、不改签名/独立验证语义。

## 1. 范围、工作流事实与权限

`[事实]` 下表只列 `on:`、job ID/显示名、权限和主要产出；矩阵展开后的 job 数见 §2。
`deploy.yml` 不在这 10 个点名文件内，但它是 `rust-tls` 候选制品的真实消费者，故一并
审计；`ci.yml`/`dependencies.yml` 作为相邻证据源单列。

| Workflow（文件） | 实际触发 | 主要 job（ID / 显示名） | 权限 | 关键产出 |
|---|---|---|---|---|
| `rust-tls.yml`（`Integration / Encrypted tunnel, failover and throughput`） | `pull_request` 路径集（`:36-61`）；`push` 固定分支（`:10-35`）；`workflow_dispatch`；`acceptance-scope` 只对同仓库非草稿 `work/boreas-next`→`main` 放行完整验收 | `acceptance-scope` / `openssl-rust-mtls` / `functional-netns` / `serial-performance` / `mandatory-acceptance` | `contents: read`（`:63-64`） | 候选二进制、runtime tar、mesh 可执行文件、证据日志（`:1024-1050`） |
| `performance.yml`（`Integration / Network delay, loss and routing matrix`） | `workflow_run` 监听上面的显示名，仅 `main`、`completed`（`:4-7`）；`workflow_dispatch` 需合法 `source_run_id` | `source` / `netem`（4 档矩阵）/ `routing` / `window-diagnostic`（手动） | `contents: read`, `actions: read`（`:19-21`） | `netem-<run>-…`、`routing-matrix-<run>`、`window-diagnostic-<run>` |
| `pre10-perfgate.yml`（`Pre10 / strict 500 Mbps merge gate`） | `push` 仅 `test/pre10-perfgate`；`pull_request` 到 `main`（**无 paths 过滤**）；手动可给 `candidate_sha`（`:3-13`） | `contract` / `gate` / `required` | `contents: read`（`:15-16`） | `pre10-perfgate-<run>-<attempt>` |
| 旧 Node 验收 workflow（已删除）（旧 Node 验收 workflow（已删除）） | `push` 仅 `feat/node-v3-runtime`；`pull_request` 路径 `crates/**`（`:2-7`）；手动 | `runtime`（未写显示名，默认 job id） | `contents: read`（`:8-9`） | `node-v3-format`（常量名） |
| `linux-system.yml`（`[Test] Linux TUN real-device tests (netns)`） | `push`、`pull_request`、`workflow_dispatch`，三者均**空过滤**（`:12-15`） | `linux-tun-device` / `Real Linux TUN integration (Ubuntu)` | `contents: read`（`:17-18`） | `native-device-linux-<run>` |
| `platforms.yml`（`Package / Five-platform development builds (no release)`） | `push` 仅 `main`/`work/v111-handoff` + 路径；手动；无 PR（`:24-35`） | `build-test`（5 目标矩阵）/ `linux-runtime-compat`（8 容器矩阵）/ `development-bundle` | `contents: read`（`:37-38`） | `boreas-development-<target>-<run>`、`container-runtime-…`、`boreas-development-release-<run>` |
| `openwrt.yml`（`[Test] OpenWrt rootfs and static pq768 daemon`） | `workflow_dispatch`；`push` 仅 `main`/`work/v111-handoff` + 路径（`:6-20`） | `build-and-netns`（x86_64/aarch64 矩阵） | `contents: read`（`:22-23`） | `boreas-openwrt-<arch>-<run>` |
| `publish-prerelease.yml`（`[Release] Build and publish (stable or prerelease)`） | 仅 `workflow_dispatch` + 必填 `tag`（`:9-15`） | `validate-tag` / `build-test` / `linux-runtime-compat` / `openwrt` / `pq768-linux` / `publish` | workflow 级 `contents: write`（`:17-18`） | GitHub Release、`release-manifest.json` 提交到 `release` 分支（`:713-781`） |
| `release-promotion-gate.yml`（`[Release] Production promotion gate (fail-closed; never publishes)`） | 仅 `workflow_dispatch`，必须从 `main` 派发（`:5-21`） | `promotion-verification` | `contents: read`, `actions: read`（`:23-25`）；`environment: production-promotion`（`:35`） | `production-gate-ledger-<run>`、`production-promotion-report-<run>` |
| `wss-fallback.yml`（`[Test] WSS immutable fallback and hostile scanner regressions`） | 仅 `pull_request` 路径 + 手动（`:3-12`） | `fallback`（未写显示名） | `contents: read`（`:14-15`） | `wss-fallback-<run>-<attempt>` |
| `deploy.yml`（消费者，`[Test] Secure deployment scripts (POSIX, systemd, procd)`） | `push`/`pull_request` `tools/deploy/**`；手动 `run_real_install`（`:4-24`） | `shell-regressions` / `real-static-install` | `contents: read`, `actions: read`（`:26-28`） | `deploy-regressions-<run>`、`real-install-<run>`；真实安装消费 `rust-tls` 候选 |
| `ci.yml`（相邻，`Checks / Workspace`） | `push`/`pull_request` 路径；手动（`:3-23`） | `lock`（`Cargo.lock`）/ `rust`（`Rust / Linux`、`Rust / Windows`）/ `tools`（`Tools / Vectors and packaging`） | `contents: read` | `rustfmt-patch`（仅 Linux Rust 作业上传） |
| `dependencies.yml`（相邻） | 所有 push、所有 PR、每日 cron、手动（`:3-13`） | `audit` / `reports` | `contents: read` | `dependency-audit-<run>-<attempt>`；运行 action pin 审计（`:140`） |

`[事实]` 除 `publish-prerelease` 外，所有受审 workflow 都是只读 token；`release-promotion-gate`
只在受保护的 `production-promotion` environment 中运行。`[建议]` 这一性质必须继续保持：
任何“合并/复用”方案都不得让 PR 触发路径获得 `contents: write`，也不得把发布 job 的
写 token 传给编译/测试 job。

## 2. 静态 DAG：并行度、串行链与重复构建

`[事实]` 以下是**矩阵展开后的作业实例数**与**从零构建次数**，由 `on:`、`needs:`、
脚本调用静态计数得出；不是 runner 时间。

| 事件 | 作业实例（约） | 构建后的并行消费者 | 串行链 | OpenSSL 从零构建 |
|---|---:|---|---|---:|
| Next PR → `main`（完整验收） | 22：`ci` 4、`rust-tls` 10、`pre10` 3、`dependencies` 2、`linux-system` 1、`node-v3-runtime` 1、`wss-fallback` 1 | 6 个 functional netns + 1 个 serial performance 并行；7 个 job 共用同一候选 | `acceptance-scope` → `openssl-rust-mtls`（内建 2 次 OpenSSL + 全部单测/两次 release 构建）→ 7 路消费者 → `mandatory-acceptance`；`pre10` 是 `contract`→`gate`（12 trial/16 格串行）→`required` | **5–6**：`rust-tls` 2、`pre10` 1、`wss-fallback` 1、`node-v3-runtime` 2（glibc 可能命中缓存，warm 时 1） |
| push → `main` | 约 39：`ci` 4、`rust-tls` 10、`platforms` 14、`openwrt` 2、`performance` 6、`dependencies` 2、`linux-system` 1 | `rust-tls` 7 路；`platforms` 5 个目标构建、随后 8 个容器并行；`performance` 4 档 netem + routing 并行；`openwrt` 2 并行 | `platforms`：5 构建 → 8 容器 → bundle barrier；`publish` 不在本事件；`performance` 在 `rust-tls` 成功后由 `workflow_run` 启动 | **4**：`rust-tls` 2、`openwrt` 2 |
| tag → `publish-prerelease` | 18：`validate-tag` 1、`build-test` 5、`linux-runtime-compat` 8、`openwrt` 2、`pq768-linux` 1、`publish` 1 | `build-test` 5 并行；`openwrt` 2 与 `pq768-linux` 1 在 `validate-tag` 后并行；容器 8 在 `build-test` 后并行 | 全部 → `publish` barrier；`publish` 内组装→复核→发布→manifest 提交串行 | **4**：`openwrt` 2 musl + `pq768-linux` glibc 1 + musl 1 |
| 手动 `pre10` | 3 | 无 | `contract`→`gate`→`required`；`gate` 内 12 trial × 2 round = 16 格，严格顺序 | 1 |
| 手动 `performance` | 6–7 | `netem` 4 + `routing` 1（+ 可选 `window-diagnostic`） | `source` 校验后才允许下载；无终态 barrier | 0 |
| 手动 `node-v3-runtime` | 1 | 无 | 单 job 内多个 cargo/step 串行 | 2（glibc 命中缓存时 1） |
| 手动 `wss-fallback` | 1 | 无 | 单 job 内 OpenSSL→clippy→测试串行 | 1 |
| 手动 `release-promotion-gate` | 1 | 无 | 信任工具→候选 checkout→独立 verifier→双签名 bundle 验证串行 | 0 |

`[事实]` 去重空间集中在三处：

1. **OpenSSL**：同一 `4.1.1`、`no-quic no-cms no-siv no-shared no-tests` 配置在
   Next PR 上被 `rust-tls`、`node-v3-runtime`、`pre10-perfgate`、`wss-fallback` 分别从零
   构建；glibc x86_64 配置同一，musl x86_64 配置同一（`node-v3-runtime` 与 `rust-tls`
   都用 `no-async` + musl UAPI 头）。`publish-prerelease` 仍在 `openwrt` 与
   `pq768-linux` 中各构建一次 musl x86_64。
2. **Cargo workspace**：Next PR 上至少有 7 个“编译型 cargo 作业”从零编译
   （`ci` 的 ubuntu/windows 两个、`rust-tls` 一个、`pre10` 一个、`node-v3` 一个、
   `linux-system` 一个、`wss-fallback` 一个）；push main 再加 `platforms` 的 5 个目标与
   `openwrt` 的 2 个目标，约 14 个。除 `node-v3-runtime` 的 target cache 外，没有跨作业
   cargo 缓存。
3. **定义复制**：`platforms.yml:49-199` 与 `publish-prerelease.yml:60-209` 的
   `build-test` 矩阵/步骤逐段相同；`platforms.yml:201-348` 与
   `publish-prerelease.yml:211-358` 的 8 容器矩阵也逐段相同；`openwrt.yml` 的静态
   OpenSSL/构建段与 `publish-prerelease.yml:392-447` 高度相同。

### 2.1 同机性能串行的必要性

`[事实]` `pre10-perfgate` 的串行不是习惯，而是代码契约：

- `pre10_perf_common.py:12` 固定 `FLOOR_MBPS = 500`；
  `:14` 固定 3 次重复；`:16-17` 固定两种 transport；
- `pre10_perf_gate.py:64-67` 依次遍历 transport→repetition→gso；
  `:126-129` 要求 trial 顺序等于该笛卡尔积，任何并行/乱序都会触发
  “insufficient, duplicate or nonalternating trials”；
- `:57-60` 只采集一次 host conditions；`:196` 要求恰好 16 格；
- 每个 trial 是完整 two-daemon full-duplex 业务窗口（8 秒应用负载，见
  `pre10_perf_common.py:13`、`:171-173`），共享一个 4 vCPU runner 的 CPU/带宽。

`[结论]` 把 `gate` 拆成多个并行 runner 会改变 500 Mbps 门的总体语义与可比较性，属于
“必留不动”，不是去重。若要并行，必须另立一个**不同名字、不同下限来源**的基准，
不能替换 merge gate。

`[事实]` `serial-performance` 的顺序来自同一理由：delayed 3 次（8 MiB，3 Mbps 下限）、
gigabit 3 次（256 MiB，500 Mbps）、direct 3 次、GSO 3 次，再加失败后的 1 次诊断；这些
fixture 都在一个 4 逻辑 CPU runner 上启动 Core+Edge+probe。`rust-tls.yml:1348-1350`
明确记录“独立样本即使 namespace 不同也共享 CPU 与带宽，必须串行”。保留。

`[事实]` `performance.yml` 的 4 档 netem 是**独立 runner 之间的并行**，每个 job 有自己的
namespace 与 runner，不共享 CPU；这是安全并行。`functional-netns` 的 6 个用例同理。
`netns_routing_matrix.sh:21-40` 在**一个** job 内顺序跑 4 个 routing case；这不是代码
强制，只是当前实现，拆成 4 个 job 会多 3 份 runner 准备并失去“单机四 case”的上下文，
故只列为可选（§5 B）。

### 2.2 看似重叠、实际不同：不要合并

| 对 | 相同点 | 不同点（决定不能合并） |
|---|---|---|
| `rust-tls` 的 3 个 `wss_fallback::` 测试 vs `wss-fallback.yml` | 同一测试源码、同一 `openssl-inner-tls` feature、同三条 grep | `wss-fallback` 是**独立构建/独立 job** 的安全回归；`rust-tls` 的同名测试只是大 job 的一步。`wss-fallback.yml:53` 只 `py_compile` 探针，真正的 daemon 探针在 `rust-tls.yml:437-442`（`BOREAS_TEST_WSS_FALLBACK=1` → `netns_daemon_smoke.sh:1158-1161`）。二者一个是单元/集成测试，一个是真实 daemon 探针，不能互相替代。 |
| `rust-tls` 200 ms/0.1% 8 MiB ×3 vs `performance` 200 ms/0.1% 64 MiB ×1 | 同一候选二进制、同一 RTT/丢包、同一 3 Mbps 下限 | payload、Edge 生命周期、job 数、host 不同；前者是 PR 串行样本，后者是 main 后 netem 矩阵的一档。不能把 3×8 MiB 的结果当成 64 MiB 的持续吞吐。 |
| `pre10` 16 格 500 Mbps vs `rust-tls` gigabit/direct/GSO 500 Mbps | 同一 4.1.1 源码、同一 500 十进制下限 | `pre10` 用 `pre10_perf_build.sh` 的 glibc 二进制 + build manifest + 隔离 nginx WSS，按 2 transport × 2 GSO × 1/4 stream × 2 方向聚合中位数；`rust-tls` 用 musl static 二进制 + `netns_daemon_smoke.sh` 的 cdn-wss/direct/GSO 三次样本。二者是不同构建、不同夹具、不同聚合；两者都必须保留。 |
| `platforms.yml` `build-test`/容器矩阵 vs `publish-prerelease` 同名 job | 矩阵、命令、`package.py`、静态链接/冒烟几乎逐字相同 | `platforms` 是 push main 的开发包，`publish` 是 tag 的发布证据；发布必须自包含、绑定 tag 的 `GITHUB_SHA`，不能从另一个 run 借制品。合并**定义**可谈（§5 B），合并**运行/证据**不可谈。 |
| `openwrt.yml` vs `publish-prerelease` 的 `openwrt` job | 同一 24.10.0 rootfs 下载与 static pq768 构建 | `openwrt.yml` 还做 rootfs `doctor` 与 netns smoke（`:147-199`）；`publish` 只构建/校验静态 ELF（`:430-454`），不声称 rootfs/netns。发布作业自述“未跑真实吞吐与 netns”（`:739`）。 |
| `node-v3-runtime` 的 pki/tunnel/supervisor/cli 测试 vs `rust-tls` 同 crate 测试 | 命令高度重叠 | `node-v3-runtime` 是 `docs/engineering/node-v3-acceptance.md:5` 要求的**独立 exact-SHA 验收**，含 node 专属 netns/TUN/supervisor 进程；不能因为 `rust-tls` 跑过同 crate 单测就删除或改成复用。 |
| `pre10-perfgate.contract` vs `ci.yml` 的 `tools/release` 单测 | 都跑 `test_pre10_perf_gate.py`（`ci.yml:125` 全量；`pre10:30` 单文件） | `pre10.contract` 是门的 fail-closed 自检，跟着 PR 走；`ci` 是通用工具回归。合并会让 `pre10` 依赖另一个 workflow 的触发路径，反而削弱门。保留。 |

## 3. 唯一已验候选制品：可复用边界

`[事实]` 当前候选契约（`rust-tls`）：

- 二进制 artifact：`boreas-hop-node-linux-x86_64-<run_id>`，由 `id: acceptance_binary`
  上传（`rust-tls.yml:963-974`），`overwrite: true`，内容为 `hop-node-linux/`
  （`boreas`、`boreas-linux-x86_64-musl-pq768`、`README-DEVELOPMENT.txt`、`SHA256SUMS`）；
- runtime artifact：`rust-tls-runtime-<run_id>-<run_attempt>`（`:1006-1023`），
  内容为 `runtime.tar`（`openssl` + `openssl.cnf`）与 `source-sha`；
- mesh artifact：`rust-tls-mesh-executables-<run_id>-<run_attempt>`（`:975-1005`），
  只在特定 ref 生成，供 `functional-netns` 的 mesh case 用 `artifact-ids` 下载；
- 内部消费者用 `needs.openssl-rust-mtls.outputs.binary_id`/`runtime_id`/`mesh_id`
  （`:114-117`、`:1082-1086`、`:1181`），下载后各自校验 `SHA256SUMS`、README 的
  `Source commit: <GITHUB_SHA>` 与 runtime 的 `source-sha`（`:1088-1099`、`:1277-1289`）。

| 消费者 | 制品 | 复用方式 | 已保留的校验 | 结论 |
|---|---|---|---|---|
| `functional-netns` 6 用例 | 同一 run 的二进制 + runtime | `artifact-ids` 同 run 下载 | `sha256sum --check --strict`；`Source commit`；`git rev-parse HEAD == GITHUB_SHA` | 安全并行，继续 |
| `serial-performance` | 同一 run 的二进制 + runtime | 同上 | 同上 | 安全串行，继续 |
| `performance` netem/routing/window | 跨 run 的二进制 | `source_run_id`/`workflow_run.id` → API 校验 `main`、`push` 或 `workflow_dispatch`、成功、`workflow.path == rust-tls.yml`、40-hex SHA（`:44-66`），再按 run id 下载 | `sha256sum --check --strict`；checkout 到 source SHA（`:113-130`、`:174-187`、`:234-249`） | 唯一允许的跨 run 模式；继续 |
| `deploy` `real-static-install` | 跨 run 的二进制 | 手动 `source_run_id` + 同样的 API 校验（`deploy.yml:84-111`） | `SHA256SUMS`；静态 `test-real-install.sh` | 继续，但建议补 `Source commit` 行校验 |
| `openwrt` x86_64/aarch64 | 自己构建的 static pq768 | 不复用 | 自己构建 + `verify_static_linux.py` + rootfs/netns | 不同 OpenSSL 选项（`no-legacy`、musl UAPI）与不同证据边界；继续自建 |
| `publish-prerelease` 的 openwrt/pq768 | 自己构建 | 不复用 | 自己构建 + 静态链接 + bundle 复核 | tag 发布必须自包含；继续 |
| `platforms` 五目标 | 自己构建 | 不复用 | 自己构建 + package/verify | 五平台证据；继续 |
| `node-v3-runtime` | 自己构建 glibc/musl | 不复用 | 自己构建 + 静态/签名/supervisor | node 专属 feature/进程；继续 |
| `wss-fallback` | 自己构建 glibc 测试二进制 | 不复用 | 自己构建 + 三条 grep | 独立安全回归；继续 |

`[建议]` **不要重命名** `boreas-hop-node-linux-x86_64-<run_id>`：它同时被
`performance.yml:118/179/239` 与 `deploy.yml:114` 按名字消费，且
`docs/engineering/handshake-stage-evidence.md:14` 已记录历史 artifact 名与 ID。若要
增强可验证性，采用**加文件不改名**：在 `hop-node-linux/` 内新增
`candidate-manifest.json`，至少包含
`{"schema":"boreas.candidate.v1","source_sha":"…","binary_sha256":"…","target":"x86_64-unknown-linux-musl","features":["openssl-inner-tls"],"openssl":{"version":"4.1.1","options":[…]}, "run_id":"…","run_attempt":"…"}`；
所有消费者先校验 manifest 再校验 `SHA256SUMS`。这是同 run/跨 run 都可用的加法，不改变
现有下载契约。

`[建议]` 跨 workflow 的不变量（任何方案都必须写进评审）：

1. **same-run**：同一 run 内的消费者只允许用 `artifact-ids` 或同 run 的 `needs` 输出，
   不得从“另一个 PR/另一个 run”借候选；
2. **exact-SHA**：跨 run 只允许 `main` 上成功、`workflow.path` 精确、40-hex
   `head_sha`、artifact 名含该 run id、下载后 `SHA256SUMS` + `Source commit` 双重绑定；
3. **PR 不带写 token**：任何在 `pull_request` 上运行的新 job/workflow 只能是
   `contents: read`；发布写权限只属于 `publish`（且只在手动 dispatch 时存在）；
4. **不搬签名**：release-promotion 的 bundle/verifier/ledger 与 publish 的自建制品
   保持分离，不能互相“优化”成共享 run。

## 4. 命名与同步表

### 4.1 英文 workflow 显示名

`[建议]` 统一前缀为 `Integration /`、`Performance /`、`Platform /`、`Packaging /`、
`Security /`、`Release /`。`rust-tls` 的显示名是 `workflow_run` 的唯一机器耦合，
**不要为了好看单独改**；若改，必须与 `performance.yml:5` 同一提交落地。

| 现在 | 建议 | 同步义务 | 风险 |
|---|---|---|---|
| `Integration / Encrypted tunnel, failover and throughput` | 保留（或 `Integration / Encrypted tunnel E2E and throughput`） | 改则同步 `performance.yml:5`；文件路径校验 `performance.yml:61`、`deploy.yml:106` 不变；用一次 main push 验证自动触发（`workflow_dispatch` 不能验证 `workflow_run`） | 高：漏改则 performance 静默不跑 |
| `Integration / Network delay, loss and routing matrix` | 保留（已清晰） | 无机器耦合；`docs/engineering/ci-workflows.md:7` 可同步 | 低 |
| `Pre10 / strict 500 Mbps merge gate` | `Performance / strict 500 Mbps merge gate` | 无 `workflow_run`；`docs` 中 “Pre10” 术语可保留为历史 | 低 |
| 旧 Node 验收 workflow（已删除） | `Node v3 / runtime acceptance` | 同步 `docs/engineering/node-v3-acceptance.md:5`、`boreas-next-validation.zh-CN.md` 的引用 | 中：验收文档点名该 workflow |
| `[Test] Linux TUN real-device tests (netns)` | `Platform / Linux TUN real-device tests (netns)` | 无机器耦合；job 名 `Real Linux TUN integration (Ubuntu)` 是文档中的门名，**不要改 job 名** | 低 |
| `Package / Five-platform development builds (no release)` | `Packaging / five-platform development builds (unsigned)` | `docs/engineering/platform-release-gates.md` 有引用 | 低 |
| `[Test] OpenWrt rootfs and static pq768 daemon` | `Platform / OpenWrt rootfs and static pq768 daemon` | 无机器耦合 | 低 |
| `[Release] Build and publish (stable or prerelease)` | `Release / build and publish (stable or prerelease)` | 无机器耦合；手动路径 | 低 |
| `[Release] Production promotion gate (fail-closed; never publishes)` | `Release / production promotion verification (fail-closed; never publishes)` | 无机器耦合；environment 名不变 | 低 |
| `[Test] WSS immutable fallback and hostile scanner regressions` | `Security / WSS immutable fallback and hostile scanner regressions` | 无机器耦合；`boreas-next-validation` N9 有引用 | 低 |

### 4.2 Job 显示名（= GitHub check 名）

`[事实]` 以下是当前工作区的门名（`boreas-next-validation.zh-CN.md:196-201`；
`ci.yml` 的显示名刚由并行改动从 `Quick checks` 改为 `Checks / Workspace`）：
`Cargo.lock`、`Rust / Linux`、`Rust / Windows`、`Tools / Vectors and packaging`、
`Real Linux tunnel with the pinned OpenSSL security snapshot`、
`Functional netns / <case>`、`Isolated serial netns performance`、
`Mandatory real-device acceptance`、`Pre10 performance merge gate`、
`Locked RustSec CVE gate`、`Real Linux TUN integration (Ubuntu)`。
`[建议]` **冻结这些名字**；分支保护当前虽关闭（既有文档核对），但门名是人工核对入口，
改名只会制造“旧文档/新 check”漂移。只给未命名的 job 加清晰显示名：

| 文件/job ID | 现在 | 建议显示名 | 同步 |
|---|---|---|---|
| 旧 Node 验收 workflow（已删除） / `runtime` | 无（默认 `runtime`） | `Node v3 runtime acceptance (exact SHA)` | 无 job 引用；文档若点名旧名需同步 |
| `wss-fallback.yml` / `fallback` | 无（默认 `fallback`） | `WSS fallback and scanner regressions` | 无 |
| `performance.yml` / `source` | `Validate exact trusted backend artifact source` | `Validate exact trusted source run and artifact` | 无 |
| `performance.yml` / `routing` | `Policy and asymmetric routing / MTU 1280 and 1500` | 保留 | 无 |
| `rust-tls.yml` / `openssl-rust-mtls` | `Real Linux tunnel with the pinned OpenSSL security snapshot` | 保留（门名） | 文档已引用 |
| `rust-tls.yml` / `serial-performance` | `Isolated serial netns performance` | 保留（门名） | 文档已引用 |

### 4.3 Job ID 的代码内耦合（改名必须同文件同步）

| 文件 | Job ID | 被谁引用 | 改名的同步点 |
|---|---|---|---|
| `rust-tls.yml` | `acceptance-scope` | `openssl-rust-mtls`/`functional-netns`/`serial-performance`/`mandatory-acceptance` 的 `needs` 与 `outputs` | 4 处 `needs` + 所有 `needs.acceptance-scope.outputs.*` |
| `rust-tls.yml` | `openssl-rust-mtls` | 两个下游 `needs`、`outputs.binary_id/runtime_id/mesh_id` | `functional-netns:1054`、`serial-performance:1248`、`mandatory:1463` |
| `rust-tls.yml` | `functional-netns` / `serial-performance` | `mandatory` 的 `needs` | `:1463` |
| `rust-tls.yml` | step IDs `acceptance_binary` / `acceptance_runtime` / `acceptance_mesh_binary` | `outputs` 块与上传步骤的 `id` | `:114-117`、`:963-1023`；`steps[format('acceptance_{0}', matrix.case)]` 还要求 `acceptance_<case>` 精确匹配 6 个 case |
| `performance.yml` | `source` / `netem` / `routing` / `window-diagnostic` | 三个消费者的 `needs: source` 与 `needs.source.outputs.*` | `:70`、`:169`、`:221`、`:110-111` 等 |
| `pre10-perfgate.yml` | `contract` / `gate` / `required` | `gate.needs: contract`；`required.needs` 与 result 检查 | `:36`、`:106-113` |
| `platforms.yml` | `build-test` / `linux-runtime-compat` / `development-bundle` | `needs` + 下载 artifact 名 | `:203`、`:352-355`、`:366-390` |
| `publish-prerelease.yml` | `validate-tag` / `build-test` / `linux-runtime-compat` / `openwrt` / `pq768-linux` / `publish` | `needs` + `needs.validate-tag.outputs.tag/channel` + 下载名 | `:62`、`:213`、`:362`、`:465`、`:595-600`、`:612-654` |

### 4.4 Artifact 名与消费链

| 生产者（workflow/job） | Artifact 名 | ID 暴露 | 消费者 | 改名/重跑注意 |
|---|---|---|---|---|
| `rust-tls` / `acceptance_binary` | `boreas-hop-node-linux-x86_64-<run_id>` | `binary_id` = `steps.acceptance_binary.outputs.artifact-id` | 同 run 用 `artifact-ids`；`performance`/`deploy` 用名字+run-id | 外部契约；不改名；名字不含 attempt，重跑依赖 `overwrite: true`（`:973`） |
| `rust-tls` / `acceptance_runtime` | `rust-tls-runtime-<run>-<attempt>` | `runtime_id` | 同 run `functional`/`serial` | 内部；改名需同步两个 `artifact-ids` |
| `rust-tls` / `acceptance_mesh_binary` | `rust-tls-mesh-executables-<run>-<attempt>` | `mesh_id` | 同 run mesh case | 内部；改名需同步 `:1181` |
| `rust-tls` / evidence | `rust-tls-<run>` | 无 | 文档/人工 | `ci-workflows.md:17` 引用；`overwrite: true` |
| `rust-tls` / functional | `rust-tls-functional-<case>-<run>-<attempt>` | 无 | 人工 | 文档引用；case 名与 matrix/step id 绑定 |
| `rust-tls` / performance | `rust-tls-performance-<run>-<attempt>` | 无 | 人工 | 文档引用 |
| `performance` / netem | `netem-<run>-<rtt>ms-<loss>pct-rate-<rate>` | 无 | 人工 | `rate` 当前恒为 `unlimited`；可读性差但无消费者 |
| `performance` / routing | `routing-matrix-<run>` | 无 | 人工 | `docs/engineering/routing-matrix.md:129` 的示例名是 `routing-matrix-evidence`（示例，不是工作流契约）；建议改文档而不是改工作流 |
| `performance` / window | `window-diagnostic-<run>` | 无 | 历史文档 `handshake-stage-evidence.md:15` | 历史名不改 |
| `platforms` / build-test | `boreas-development-<target>-<run>` | 无 | 同 run 容器 job + bundle | 两个位置按名字下载（`:270`、`:366-390`）；改名必须同步 5 处 + publish |
| `platforms` / container | `container-runtime-<target>-<distro_slug>-<run>` | 无 | 人工 | 证据 only；无 attempt，重跑可能冲突（见 §5 B4） |
| `platforms` / bundle | `boreas-development-release-<run>` | 无 | 人工/文档 | `platform-release-gates.md:58` 引用 |
| `publish` / build-test | `boreas-development-<target>-<run>` | 无 | 同 run 容器 + publish | 与 platforms 同名但不同 run；不要跨 run 混用 |
| `publish` / openwrt | `boreas-openwrt-<arch>-<run>` | 无 | 同 run publish | 改名需同步 `:642-648` |
| `publish` / pq768 | `boreas-pq768-<run>` | 无 | 同 run publish | 改名需同步 `:654` |
| `openwrt` | `boreas-openwrt-<arch>-<run>` | 无 | 无 workflow 消费者 | 与 publish 同名但不同 run；不要混用 |
| `pre10` | `pre10-perfgate-<run>-<attempt>` | 无 | 人工 | 已有 attempt |
| `wss` | `wss-fallback-<run>-<attempt>` | 无 | 人工 | 已有 attempt |
| `linux-system` | `native-device-linux-<run>` | 无 | 人工 | 无 attempt；重跑语义待核查 |
| `node-v3-runtime` | `node-v3-format` | 无 | 人工 | 常量名、无 attempt；重跑语义待核查 |
| `release-promotion-gate` | `production-gate-ledger-<run>`、`production-promotion-report-<run>` | 无 | 人工 | 无 attempt；重跑语义待核查 |
| `ci` | `rustfmt-patch` | 无 | 人工 | 常量名、无 attempt；重跑语义待核查 |

### 4.5 `workflow_run`、文件路径与名字的同步表

`[事实]` 全仓库只有一处按 `workflows:` 名字触发的 `workflow_run`，但另外两处按
**文件路径**校验来源；三者必须区分：

| 机器耦合 | 位置 | 当前值 | 重命名时必须同提交修改 | 如何验证 |
|---|---|---|---|---|
| `workflow_run.workflows`（按显示名） | `performance.yml:4-7` | `'Integration / Encrypted tunnel, failover and throughput'` | 只改 `performance.yml:5`；文件路径校验不变 | 用一次 `main` push 或一次完整 `rust-tls` main 运行验证自动触发；`workflow_dispatch` 不能验证 `workflow_run` |
| `workflow['path']` 来源校验 | `performance.yml:60-62` | `.github/workflows/rust-tls.yml` | 若重命名文件：`performance.yml:61`；否则不改 | 手动 dispatch 一个合法旧/新 run，确认通过；非法 id 必须失败 |
| `workflow['path']` 来源校验 | `deploy.yml:103-107` | `.github/workflows/rust-tls.yml` | 若重命名文件：`deploy.yml:106`；否则不改 | 手动 `run_real_install=true` + 合法 `source_run_id` |
| 自身 `paths` | `rust-tls.yml:35`、`:61` | `.github/workflows/rust-tls.yml` | 若重命名文件：同步两处 `paths`，否则不改 | 改自身 workflow 后应触发一次 |
| 显示名（无机器触发） | `performance.yml` 自身、`pre10`、`node-v3`、`wss`、`platforms`、`openwrt`、`publish`、`release-promotion` | 见 §4.1 | 仅更新文档/人工核对入口 | `git grep` 名字，确认无 `workflow_run` 遗漏 |

`[建议]` **不要重命名 `rust-tls.yml` 文件**；显示名如需改，必须与
`performance.yml:5` 同一提交，且合并后立刻用一次 main 运行验证，否则
`performance` 会静默不跑（这是最危险的“假绿/无检查”）。

## 5. 三层改动建议

### 5.A 可直接消除（精确到文件/步骤；先证明无依赖）

**A1. 固定 36 处浮动作引用（最高优先，尤其 `release-promotion-gate`/`publish`）。**

`[事实]` `actions/checkout@v7`、`actions/upload-artifact@v7`、
`actions/download-artifact@v8`、`actions/setup-python@v7`、
`dtolnay/rust-toolchain@stable` 的 reviewed commit 已在
`tools/dependencies/action-pins.json`；`action-pins-inventory.json` 的 ceiling 允许
“只降不升”。替换如下（行号为本审计时）：

| 文件 | 浮动作 | 替换 |
|---|---|---|
| `performance.yml:113,174,234` | `actions/checkout@v7` | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7` |
| `performance.yml:116,177,237` | `actions/download-artifact@v8` | `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8` |
| `performance.yml:131,191,252` | `actions/setup-python@v7` | `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7` |
| `performance.yml:161,201,342` | `actions/upload-artifact@v7` | `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7` |
| `linux-system.yml:31` | `actions/checkout@v7` | 同上 checkout pin |
| `linux-system.yml:33` | `dtolnay/rust-toolchain@stable` | `dtolnay/rust-toolchain@39008827e6b4319a349e9a42dfc90579dd25f1ca # stable snapshot` |
| `linux-system.yml:42` | `actions/setup-python@v7` | 同上 setup-python pin |
| `linux-system.yml:92` | `actions/upload-artifact@v7` | 同上 upload pin |
| `platforms.yml:85,358` | `actions/checkout@v7` | 同上 checkout pin |
| `platforms.yml:123` | `dtolnay/rust-toolchain@stable` | 同上 rust-toolchain pin |
| `platforms.yml:137,359` | `actions/setup-python@v7` | 同上 setup-python pin |
| `platforms.yml:191,338,416` | `actions/upload-artifact@v7` | 同上 upload pin |
| `platforms.yml:268,364,370,376,382,388` | `actions/download-artifact@v8` | 同上 download pin |
| `release-promotion-gate.yml:54,82` | `actions/checkout@v7` | 同上 checkout pin |
| `release-promotion-gate.yml:65` | `actions/setup-python@v7` | 同上 setup-python pin |
| `release-promotion-gate.yml:122` | `actions/download-artifact@v8` | 同上 download pin |
| `release-promotion-gate.yml:148,157` | `actions/upload-artifact@v7` | 同上 upload pin |

`[如何证实不受依赖]` 这是同一 reviewed 版本的精确 commit 替代浮 tag，运行代码不变；
`check-action-pins.py:127-131` 明确允许 ceiling 降到 0；改后 `dependencies.yml:140`
的 `--verify-remote` 和 `:193` 的 `--self-test` 会继续审计。落地后
`action-pins-inventory.json` 中这 4 个 workflow 的条目应被删除或计数降为 0（只降不升）。
不涉及任何触发、权限、artifact 名或阈值。

**A2. 删除 `linux-system.yml:56-58` 的 `cargo check -p boreas-tun`。**

`[如何证实不受依赖]` 紧随其后的 `cargo clippy -p boreas-tun --all-targets`（`:60-62`）
已经完成类型检查；`:64-74` 的 `cargo test` 还会编译测试目标。`cargo check` 不产出文件、
不被任何后续 `if`/artifact/script 读取（该文件没有 `id:`）。`ci.yml:96-99` 也在
ubuntu 上跑 workspace clippy/test；`linux-system` 的独特证据是 root + `BOREAS_REQUIRE_TUN=1`
的真实 TUN 测试，不依赖这条 check。删除后 job 的失败条件不变（clippy/test 仍会失败）。

**A3. 删除 `wss-fallback.yml:79-80` 的重复 clippy。**

`[如何证实不受依赖]` `rust-tls.yml:336-337` 在 `-p boreas-pki -p boreas-tunnel -p boreas-cli`
上以 `--features boreas-cli/openssl-inner-tls` 跑同一 clippy；`crates/boreas-cli/Cargo.toml:17-25`
表明该 feature 包含 `boreas-tunnel/openssl-inner-tls`，因此 wss 的
`-p boreas-tunnel --features openssl-inner-tls` 是其子集。两条路径都在
`crates/boreas-tunnel/**`/`crates/boreas-cli/**` 上触发；若只改
`tools/dependencies/**`（仅 wss 触发），没有 Rust 代码可 lint。clippy 无 artifact/证据
输出（`:91-97` 只上传测试日志/格式 patch/openssl 报告）。删除只减少一次重复编译，
不改变 `fallback` job 的测试与证据。

**A4. 删除 `rust-tls.yml:257-259` 的非阻塞 fmt check（低收益，可留）。**

`[如何证实不受依赖]` 该步 `continue-on-error: true`，不可能让 job 失败；它不产出
artifact，也不被后续步骤读取。`:244-256` 已对 6 个 crate 执行 `cargo fmt`，`:257-259`
再对全 workspace 做 `--check` 只可能产生 annotation，不会阻断。删除不改变测试证据；
保留也无害，故列为“可消可不消”。

**A5. 删除 `wss-fallback.yml:77-78` 的 fmt/patch 上传（低收益，需确认人工是否使用 patch）。**

`[事实]` `fallback-format.patch` 在 `:92-96` 上传，但仓库中无脚本/工作流消费它；
format 发生在一次性 checkout 上，不改变测试输入。若团队仍人工查看 patch，保留。

### 5.B 先等证据 / 需设计（不要现在动）

**B1. 规范化 OpenSSL 构建缓存，把 Next PR 的 5–6 次降到约 2 次（glibc/musl 各一次）。**

`[事实]` `node-v3-runtime.yml:35-60` 已有可复用的 glibc 缓存（key
`v3-verified-openssl-411-cb6a1080-no-quic-cms-siv-v1`，路径 `.rust-tls-openssl` +
`openssl-src`），命中后仍执行 `verify-openssl-build.sh`（`:56-60`）。但：

- `rust-tls.yml:153-195` 把“构建 + 验证”放在**同一步**，且后续
  `:368`/`:433`/`:967`/`:1008`/`:1017` 都用 `steps.openssl_build.outcome == 'success'`
  作前置条件。**不能简单加 cache 后跳过整步**：如果把 `id: openssl_build` 留在会跳过的
  构建步，cache 命中会让该 step 变 `skipped`，从而把 daemon 构建、候选上传、
  functional/serial 全部跳过，最终 `mandatory` 红；正确做法是拆成
  “cache restore → 仅在 miss 时 make → 每次都 verify”，并让依赖步骤改用 verification
  的 outcome，而不是 build 的 outcome。
- `wss-fallback` 的 glibc 配置与 `node-v3`/`rust-tls` 相同；`pre10` 的 glibc 也相同，
  但 `pre10` 的 500 Mbps 门必须使用 `pre10_perf_build.sh` 生成的 manifest/二进制，
  缓存前缀必须仍由 `verify-openssl-build.sh` 和 `pre10_perf_manifest.py` 绑定。
- 现有相邻 workflow 已有三个不同 key（`v3-…`、`a3-…`、`a1-…`），且
  `pre10-failover.yml`/`transport-boundary.yml` 的 cache 只缓存 prefix、不缓存 source，
  命中后**不重跑** `verify-openssl-build.sh`。这是反例：任何统一缓存方案必须
  “每次命中都验证”，最好连 `openssl.tar.gz` 摘要一起验证。

`[建议的验证门槛]` 在非发布分支比较 cache miss/hit 两次：`verify-openssl-build.sh`
必须成功、`openssl-{runtime,build}.txt` 必须存在、候选二进制 `sha256` 与无缓存构建
一致（若构建不可复现则至少 `verify_static_linux.py`/测试全绿）；再决定是否让
`pre10` 使用缓存。**在拿到这些证据前，不改 500 门。**

**B2. `publish-prerelease` 的 musl x86_64 OpenSSL 构建 4→3（同 run 去重）。**

`[事实]` tag 运行里 `openwrt` x86_64（`:392-447`）与 `pq768-linux`（`:543-555`）各构建
一次 musl x86_64；`openwrt` aarch64 再构建一次；`pq768-linux` 另构建 glibc x86_64。
同一个 run 内可由新的 `openssl` job 产出 3 个 prefix（glibc x86_64、musl x86_64、
musl aarch64），两个消费者下载。它保持 same-run/exact-SHA、不跨 run，但会：

- 让 `pq768-linux`/`openwrt` 从 `needs: validate-tag` 变成 `needs: openssl`（增加 barrier）；
- 需要把 prefix 打包为 artifact 并保留 `verify-openssl-build.sh` 证据；
- 改变发布路径的 DAG/重跑语义。

`[建议]` 先做一次**非发布**的 tag 排练（例如仅验证 build/verify，不执行 `gh release create`
的 dry-run 分支），确认 artifact 路径、`SHA256SUMS`、`verify_static_linux.py` 与
`publish` 下载全部不变，再改。不要为了省一次构建而把发布制品改成跨 run 复用。

**B3. 把 `platforms`/`publish` 的相同矩阵抽成 `workflow_call`（只去重定义，不去重运行）。**

`[事实]` 两份 `build-test` 与 8 容器矩阵逐段相同（见 §2）。可抽
`.github/workflows/_package-five-platforms.yml`，由两者 `uses:` 调用；同一 caller run
内 artifact 名仍含 caller 的 `github.run_id`，下载关系不变。风险：发布路径新增一层
可复用 workflow，任何输入/artifact 语义偏差都会影响 tag；需要一次 tag 排练与
`make_index.py`/`verify_bundle.py` 复核。**收益是消除漂移，不是减少 runner 次数**，
所以不要把它宣传成性能优化。

**B4. Artifact attempt/re-run 语义统一（先核查 GitHub 行为）。**

`[事实]` 同名 artifact 的处理不一致：`rust-tls` 候选/证据用 `overwrite: true`
（`:973`、`:1049`），`wss`/`pre10` 名含 `run_attempt`；但 `native-device-linux-<run>`、
`node-v3-format`、`production-gate-ledger-<run>`、`rustfmt-patch` 既不含 attempt 也没有
`overwrite`。`actions/upload-artifact` v4+ 对同一 run 内重名通常拒绝；整个 workflow
重跑是否与 job 重跑同语义，需要一次实际重跑核对（本文不联网、不触发）。
`[建议]` 仅对**无消费者**的证据 artifact 加 `-<attempt>`（linux/node-v3/release/ci）；
`boreas-development-*`、`boreas-openwrt-*`、候选名保持冻结，以免破坏下载链。

**B5. `performance` 的 routing 4 case 拆并行（可选，收益有限）。**

`[事实]` `netns_routing_matrix.sh:21-40` 顺序跑 `policy-1500`/`asymmetric-1500`/
`policy-1280`/`asymmetric-1280`，每个 case 独立 `case_out`。拆成 4 job 可缩短墙钟，
但每 job 都要重新下载/解包/装工具，且不再是“同一台机器上的四 case”证据；除非
明确需要墙钟，否则保留。

### 5.C 必留不动（改动会削弱安全/证据）

1. **500 下限与 pre10 语义**：`pre10_perf_common.py:12`、`:14-17`、
   `pre10_perf_gate.py:57-60`、`:64-67`、`:126-129`、`:196`；`rust-tls.yml:1318-1319`
   （延迟档 3 Mbps）、`:1340`/`:1369`/`:1431`（500）。不改阈值、不改 16 格、不改
   串行顺序、不按 CPU 型号放宽。
2. **预发布/晋升签名与独立验证**：`release-promotion-gate.yml` 的
   `environment: production-promotion`、`tools/gates` 单测、
   `production_promotion.py --check-ledger`、独立 verifier URL/SHA（`:94-119`）、
   bundle 双签名验证（`:130-144`）；`publish-prerelease` 的自建发布与
   `release-manifest.json` 提交（`:713-781`）。不共享 run、不共享 token、不合并两者。
3. **已有事件触发**：`rust-tls` 的 push 分支与 PR paths、`ci`/`platforms`/`openwrt` 的
   push 分支、`pre10` 的无 paths PR 触发、`performance` 的 `workflow_run.branches: [main]`、
   `dependencies` 的全 push/PR/cron、`linux-system` 的空过滤。不为省成本加 paths/分支
   过滤。
4. **历史手动诊断**：`window-diagnostic`、`single_circuit_diagnostics`、
   `candidate_sha`、`source_run_id`、`deploy.run_real_install`、`node-v3`/`wss` 手动
   入口都保留；诊断失败不得改写成通过。
5. **独立设备/平台证据**：`node-v3-runtime` 的 exact-SHA 验收、`wss-fallback` 的独立
   安全回归、`openwrt` 的 rootfs/netns、`platforms` 的五平台/容器、`linux-system` 的
   root TUN、`native-device` 的 Wintun/utun guard。不要用一个 workflow 的绿灯替代另一个。
6. **skipped 语义**：`rust-tls` 的 `mandatory-acceptance:1482-1502` 已把
   `FUNCTIONAL/DELAYED/GIGABIT/DIRECT/GSO/PERFORMANCE` 的 `skipped` 当作失败；
   `pre10.required:103-113` 已把 `contract/gate` 的 skipped 当作失败。不要把这类检查
   改成 `if: success()` 或只看 workflow 颜色。
7. **PR 不带写 token**：所有 PR 触发的 workflow 继续 `contents: read`；`publish` 的
   `contents: write` 只给发布 job。`release-promotion` 继续只读 + environment。
8. **max-flash**：仓库没有该字面标识；按语义保留“同一候选不被重复验收”。不要因为
   去重而重跑 `platforms`/`openwrt` 去“确认” `publish`，也不要把发布制品从另一个 run
   借来再验收一次。

## 6. 外部脚本/证据索引

`[事实]` 以下脚本是 10 个 workflow 的证据来源；改动 workflow 时必须同步检查它们的
输入环境变量与 marker 断言。

| 脚本 | 调用者（步骤） | 产出/证据 | 备注 |
|---|---|---|---|
| `tools/dependencies/fetch-openssl.sh` + `verify-openssl-build.sh` | `rust-tls:159/185`、`node-v3:49/59/114`、`openwrt:81/112`、`publish:399/426/490/511/552`、`wss:59/70`、`pre10`（经 `pre10_perf_build.sh:18/28`） | `openssl-runtime.txt`/`openssl-build.txt`；校验版本、禁用选项、静态链接、X25519MLKEM768/ML-DSA-65 | 只允许在 Actions 运行（脚本要求 `GITHUB_ACTIONS=true`）；缓存命中必须重跑 |
| `tools/release/netns_daemon_smoke.sh` | `rust-tls:378/418/440/453/1113/1131/1149/1163/1216/1328/1353/1378/1397/1440`、`performance:156/287`、`openwrt:197`、`pre10`（经 gate/hook） | 真实 netns/TUN/WSS；`overlay_*`、`resource_*`、`private_dns*`、`pool_cutover*`、`dns_replica*`、`wss_fallback_daemon=`、`multi_active*` | 单一夹具承载多种 case；`BOREAS_TEST_WSS_FALLBACK=1` 时才跑 `netns_wss_fallback_probe.py`（`:1158-1161`） |
| `tools/release/netns_routing_matrix.sh` | `performance:197` | 4 case 的 `setup.ok`/`ready.ok`/`verify.ok` 与 `smoke.log` | 要求 static ELF、root、`/dev/net/tun`；顺序 4 case |
| `tools/release/netns_overlay_perf.py` | 由 smoke 调用（`rust-tls:481` 复制） | 双向吞吐/完整性/CPU/RSS | 500/3 Mbps 断言的执行器 |
| `tools/release/network_policy_test_fixture.py` | `rust-tls:481`（复制到临时目录） | 签名 policy fixture | 与 initial-backup 负例共用 |
| `tools/release/native_device_guard.py` | `linux-system:81` | 精确测试名 + marker；拒绝 skipped/failed/ignored | `native-device.yml` 也用于 Windows/macOS |
| `tools/release/pre10_perf_build.sh` + `pre10_perf_manifest.py` | `pre10:72`、manifest | 500 门专用 glibc 二进制 + `manifest.json`（source/binary/OpenSSL/evidence SHA） | 不能拿 `rust-tls` 的 musl 二进制替代 |
| `tools/release/pre10_perf_gate.py` + `pre10_perf_common.py` | `pre10:81` | 16 格中位数、500 下限、host/CPU/cgroup 证据 | `:126-129` 强制顺序；`:196` 强制 16 格 |
| `tools/release/verify_static_linux.py` | `rust-tls:414`、`openwrt:141`、`platforms:150`、`publish:160/451/560`、`node-v3:116` | `static-linkage*.json`；无 PT_INTERP/DT_NEEDED | 只看实际打包的 release 二进制 |
| `tools/release/package.py` / `make_index.py` / `verify_bundle.py` / `functional_smoke.py` | `platforms:160/188/395/404`、`publish:170/198/659/668` | 开发归档、五目标 index、bundle 复核、`doctor/self-check` 冒烟 | 发布/开发包的名称与 `SHA256SUMS` 由这些脚本校验 |
| `tools/release/production_promotion.py` + `promotion_ledger.py` + `tools/gates/verify.py` | `release-promotion:76-79/138-144` | ledger、双签名 bundle、独立 verifier 报告 | 只读、fail-closed；无写 token |
| `tools/deploy/build-wss-fallback.py` / `test-transport-wrapper.sh` | `wss:51-52` | 不可变 HTML/CSP 资产与 wrapper 检查 | `wss` 的独特静态检查；真实 daemon 探针在 `rust-tls` |
| `tools/deploy/test-verified-systemd.sh` / `ci-release-failure.c` | `rust-tls:464-470`、`node-v3:118-120` | supervisor/rollback 证据 | 与真实静态二进制一起跑 |
| `tools/deploy/test-real-install.sh` | `deploy:126` | 真实安装日志 | 消费跨 run 候选；需 exact-SHA 校验 |
| `tools/dependencies/check-action-pins.py` | `dependencies:140/180/193` | action pin 审计/自测 | 本文 A1 的验证器 |

## 7. 最高收益的安全改动方案（按顺序）

`[建议]` 如果只能做一组，做 S1+S2+S3；它们都不改触发、阈值、签名或 artifact 名。

**S1. 固定所有浮动作引用（§5 A1）。**

- 范围：4 个 workflow、36 处；优先 `release-promotion-gate`（它验证签名）。
  `publish-prerelease` 目前已全部使用 pinned 引用，保持现状即可。
- 验证：`dependencies.yml` 的 `check-action-pins.py --verify-remote` 与
  `--self-test`；`action-pins-inventory.json` 计数只降不升；YAML diff 只改 `uses:` 行。
- 收益：把“运行未 review 的 action 代码”从发布/晋升路径移除；不改变任何运行行为。

**S2. 发布写权限收窄 + checkout 不持久化凭据。**

- `publish-prerelease.yml:17-18`：workflow 级改为
  `permissions: { contents: read, actions: read }`；
- 在 `publish:` job（`:593`）加
  `permissions: { contents: write, actions: read }`；
- 在 `build-test`（`:95`）、`openwrt`（`:378`）、`pq768-linux`（`:474`）的
  `actions/checkout` 加 `persist-credentials: false`；`publish` 的 checkout（`:604`）
  保留凭据（它需要 `git push origin HEAD:release`，`:780`）。
- 验证：做一次不执行 `gh release create`/`git push` 的发布路径演练；若无法演练，至少在
  合并前确认 `publish` job 的 `gh release create`/`git push` 仍能拿到 job token，其余
  job 无写权限。
- 收益：把“仓库代码在写 token 下编译/测试”的爆炸半径收窄到只执行可信组装脚本的
  `publish` job；PR 路径仍无写 token。

**S3. `performance.yml` 终态门 + artifact source-SHA 绑定。**

- 新增 job（例如 `required`）：
  `if: always()`、`needs: [source, netem, routing]`、`runs-on: ubuntu-24.04`，步骤
  `test "${{ needs.source.result }}" = success`、`test "${{ needs.netem.result }}" = success`、
  `test "${{ needs.routing.result }}" = success`。这样 `workflow_run` 前置失败导致的
  skipped 会变红，而不是“没跑”。
- 在 `netem`/`routing`/`window-diagnostic` 的“Validate artifact”步骤（`:127-130`、
  `:183-190`、`:243-249`）加
  `grep -Fx "Source commit: ${{ needs.source.outputs.sha }}" artifact/README-DEVELOPMENT.txt`；
  `deploy` 同理。它在现有 `SHA256SUMS` 之外再加一条独立 SHA 绑定。
- 不改 `source` 的 API 校验、不改 `workflow_run.branches: [main]`、不改 4 档 netem 数值。
- 验证：手动 dispatch 一个合法 main run（应绿）；手动 dispatch 一个非法 run id
  （`required` 必须红）；让一个 rust-tls 失败后观察 performance 不再以 skipped 结束。

**S4. 低风险清理（可选）：§5 A2/A3/A4。**

删除 `linux-system` 的重复 `cargo check`、`wss-fallback` 的重复 clippy、
`rust-tls` 的非阻塞 fmt check；每项都按 A2–A4 的依赖证明执行，并在 PR 上确认
对应 job 的测试/证据 artifact 不变。

**S5. 先等证据再做的（不要混入 S1–S4）：§5 B1/B2/B3。**

OpenSSL 缓存、发布 musl 去重、`workflow_call` 抽矩阵，都需要一次非发布演练/证据；
它们会改变构建 provenance 或发布 DAG，不能和权限/命名改动混在一个 PR。

## 8. 落地核对清单（给实现者）

- [ ] `git grep -n "workflow_run\|workflows:" .github/workflows`：确认仍只有
      `performance.yml` 按显示名监听；若改 `rust-tls` 显示名，`performance.yml:5`
      同提交更新；若改文件名，同步 `performance.yml:61`、`deploy.yml:106` 与自身
      `paths`。
- [ ] `git grep -n "boreas-hop-node-linux-x86_64\|boreas-development-\|boreas-openwrt-\|rust-tls-runtime\|rust-tls-mesh"`：
      确认没有新增跨 run 消费者；候选名未改。
- [ ] 逐项核对 §5 A1 的 36 处 `uses:`；运行 `check-action-pins.py`（CI 的
      `dependencies.yml` 即可），确认 `action-pins-inventory.json` 计数下降且无新增。
- [ ] 核对 `publish-prerelease` 的 job 权限：`build-test`/`openwrt`/`pq768-linux` 只读；
      `publish` 写；所有非 publish checkout `persist-credentials: false`。
- [ ] 核对 `performance` 新终态门：`source`/`netem`/`routing` 任一 skipped/failure
      都必须让 workflow 红；不要用 `if: success()`。
- [ ] 核对所有 500/3 Mbps 阈值未改：`pre10_perf_common.py:12`、`rust-tls.yml:1318-1319`、
      `:1340`、`:1369`、`:1431`；`pre10_perf_gate.py:126-129`、`:196` 未改。
- [ ] 核对 `release-promotion-gate` 的 environment、verifier URL/SHA、ledger、
      双签名检查未改；`publish` 未新增签名或共享 token。
- [ ] 核对 `mandatory-acceptance` 仍枚举 `FUNCTIONAL/DELAYED/GIGABIT/DIRECT/GSO/PERFORMANCE`，
      且 `skipped` 仍失败；`pre10.required` 仍检查 `contract`/`gate` 的 success。
- [ ] 若改 job 显示名：更新 `docs/engineering/ci-workflows.md`、
      `docs/engineering/boreas-next-validation.zh-CN.md`、
      `docs/engineering/node-v3-acceptance.md` 中的门名；不要只改 YAML。
- [ ] 若改 artifact 名：同步 `performance.yml:118/179/239`、`deploy.yml:114`、
      `platforms:366-390`、`publish:612-654` 与 `docs/releases/README.md`；
      历史文档中的旧名/旧 ID 不改写。
- [ ] 任何“去重”PR 都附一份对比：同一候选的二进制 SHA、测试 marker、artifact 清单
      与改动前一致；不用 runner 分钟数作为收益证据。

## 9. 未决/待核查

1. `[待核查]` `actions/upload-artifact` v4+ 在“整个 workflow 重跑”与“单 job 重跑”下
   对同名 artifact 的实际行为；本文只按现有 `overwrite`/attempt 差异标出风险，未触发。
2. `[待核查]` 分支保护/必需检查当前关闭（既有
   `boreas-next-validation.zh-CN.md:21`），因此 job 显示名只影响人工核对；若重新开启
   保护，必须先固定 §4.2 的门名。
3. `[待核查]` `max-flash` 的实际设备/夹具不在本仓库；本文只按“不得重复验收同一候选”
   的约束执行，未把它映射到任何 job。
4. `[待核查]` `publish` 的 `git push` 与 `gh release create` 在 job 级
   `contents: write` 下仍需一次真实演练确认；本文不联网、不触发。

---

**一句话交付**：保留“一次构建、同 run 复用、跨 run exact-SHA”的候选制品边界；不要
合并发布/设备证据；先做 S1（固定 36 处 action）、S2（发布写权限收窄）、S3
（performance 终态门），再谈 OpenSSL 缓存与矩阵定义复用；500 门、签名/独立验证、
既有触发与历史诊断一律不动。
