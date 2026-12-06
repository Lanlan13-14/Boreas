# Boreas Next 实施记录

需求以 [架构提案 v2](../../Boreas-Next-Architecture-Proposal.zh-CN.md) 为准。基线是 GitHub `main` 的 `8bde51f5e4d0e32b2eb5d3addd37f0e7088f833b`，也是 `v0.1.0-pre.17` 的标签提交。迭代分支为 `work/boreas-next`；分支上的内部组件不是新版用户入口，不对外宣告与旧节点在线互通。

## 进度与集成顺序

以下阶段表与后续段落是早期开发快照，并非当前验收结果。最新变更增加了离线旧材料结构审查、地址编排与撤销日志候选组件，并为接入记录加入单文件原子快照；这些组件尚未完成实时数据面、完整持久恢复与多 Core 接线。启动阶段完成 ATTACH 后目前会明确返回 `E_RUNTIME_NOT_WIRED` 并清理网络资源，不代表节点已运行。验收以同一候选 SHA 的 CI 和真实节点测试为准。

| 阶段 | 集成边界 | 当前状态 |
|---|---|---|
| A 契约 | 协议帧/会话、配置、接入生命周期、验收四份契约交叉审核 | 草案交叉审核中，尚未封定 |
| B 传输 | 先落独立 v4 wire codec 与有界流状态机；再接 Direct/WSS 并在同一套驱动测试混合流 | 帧编解码、流控账本、流状态与调度队列已接测试；实际运行时未接线 |
| C 服务 | 接入 PUBLIC/CONTROL/ATTACH/ADDRESS/ENROLL/BUSINESS/REVOKE；接通实际 Core–Core/Edge–Core 调用并移除 v4 的旧端口依赖 | 撤销事件内存索引已接测试；未接持久日志、验签、传播、ACK 或实时断流 |
| D 身份、地址、启动 | 令配置 schema 和身份/地址对象可分别验证；验签、撤销同步、接入、地址所有权就绪后才能进入数据面 | 已接只读配置子命令；静态唯一性与动态租约状态机已接测试；签发、持久化、运行时及启动入口未接线 |
| E 系统网络 | 将事务式路由管理接入正常启动路径；验证权限、冲突、回滚、退出、重启和数据面 ACL | 只读路由规划器已接测试；未安装系统路由、未接运行时 |
| F 入网 | 持久邀请与受限签发接通两种传输；手工和邀请共用同一个配置模型；安装完成以双向业务验收为准 | 内存事务已接测试；未接首连、持久签发或安装验收 |

可以并行实现不共享接口的内部模块；跨阶段接口要在同一个契约中确定后再汇合。特别是配置结构可提前解析，不能在会话、权限、路由均未接通时把 `boreas <config>` 做成伪启动或自动回退到旧运行时。编解码、状态账本、负载夹具分别通过的证据也不能替代真实多节点验收。

四份待审契约：[传输会话与帧](../protocol/boreas-next-session.md)、[身份与接入生命周期](../protocol/boreas-next-lifecycle.zh-CN.md)、[配置](../config-v4-contract.zh-CN.md)、[验收与 CI](boreas-next-validation.zh-CN.md)。独立的 v4 `AttachmentGrant` 必须绑定本次会话、目标 Core 与当前授权世代；现有 v3 对象只提供可复用的双签和持久事务思路，不能直接被新协议接受。v4 不导入旧运行状态；独立的旧配置审查和待审核候选命令已开始实现，其当前边界见 [迁移工具](../config/next-legacy-migration.zh-CN.md)，尚不构成完整迁移验收。

### 已开始的独立基础组件

配置、邀请和已签名 endpoint 集合共享 [`NextEndpoint`](../../crates/boreas-tunnel/src/next_endpoint.rs) 的离线 locator 解析。仅接受小写 `direct://` 加数字地址/端口或 `wss://` 加主机（可带端口与路径）；不接受明文/HTTPS 别名、URL 用户信息、查询或 fragment。Direct 使用规范化数字套接字；WSS 保留 TLS 所用的 URL 主机身份并复用现有路径规范化。两者均拒绝未指定、广播或组播的字面量地址，以及需要接口 scope 的 IPv6 link-local 地址。解析不建立连接、不解析 DNS、不核验 Core；该类型尚未接到运行时。

[`next::frame`](../../crates/boreas-proto/src/next/frame.rs) 在同一专用 16 字节头上校验版本、类型、流 ID 和各类型上限；每次输入最多交付一帧，先验证头再有界分配，截断或损坏后拒绝继续解析。帧对象与解码器的调试输出不打印载荷，测试包含截断、分片、相邻帧、旧版本拒绝和调试脱敏。现有 v3 编解码和向量不变；载荷语义和允许的流仍须由会话层验证。已通过 `rustfmt --check`，测试尚未运行。

[`boreas config`](../../crates/boreas-cli/src/config/v4/cli.rs) 在 Linux 通过同一只读装配路径提供 v4 的 `check`、`show --redacted`、`digest`。只检查文件边界与配置结构，不做签名/授权校验，不建节点状态或网络对象。无 OpenSSL 后端时摘要明确不可用；非 Linux 尚无等价的安全读取，不读含秘密的路径。脱敏预览不打印私钥、授权或未解码的证书/信任原文，且不是可运行配置。未改变既有 `config-check` 或 v3 启动行为。

### 传输与信任的基线差异

生产 v3 使用 [TLS-less BWG3](../../crates/boreas-crypto/src/pq_wg.rs) 进行内层加密和双方身份验证；[`InnerTls` 适配层](../../crates/boreas-tunnel/src/openssl_inner_tls.rs) 的历史接口名不是一层 TLS 或 X.509 握手。双方按已知对端 SPKI 哈希查找公钥才可完成连接。Boreas Next 的 Direct 不新增外层 TLS，但须保留加密和 Core 验证。WSS 的站点证书不能替代后者。受限 PUBLIC/ENROLL 与只预置网络根的首次连接不能由 BWG3 现有身份解析直接提供；在独立安全设计和负例覆盖就绪前，不开放这些运行时路径。内部帧 codec 不依赖该机制的具体选型。

当前优先评估两种外层传输共用**一种**经过 NetworkRoot 授权验证的内层 TLS 1.3 通道，而非按 PUBLIC/ENROLL/已认证类别保留多套入口。此方向尚未决定：需验证固定 PQ 策略、目标 Core 与实际通道密钥绑定、标准 exporter，以及入网前后权限隔离。不会用明文、首次信任或 WSS 外层站点认证来填补缺口。独立负载测试还需分开记录低延迟 **500 Mbps** 门槛和高延迟档的现有独立门槛，不能把小窗口的握手/功能默认值当作吞吐证据。

[首连审查](../protocol/boreas-next-channel-review.zh-CN.md) 已确认现有后端是要求双方证书的严格 mTLS，NetworkRoot 本身不是 X.509 根证书。锁定版本的 [`SslRef::export_keying_material`](https://docs.rs/openssl/0.10.82/openssl/ssl/struct.SslRef.html#method.export_keying_material) 有安全绑定 API；下一步只在已验证的严格会话中测试导出。API 存在不等于 Core 引导信任、匿名和入网已接通。

另一个接线前置条件是确认**连接信用如何按池返还**。例如先发 8 KiB REVOKE（占本类保留池）、再发 8 KiB BUSINESS（占通用池），允许 BUSINESS 先被消费时，仅含增量 `8192` 的 `CONN_WINDOW` 无法说明要归还哪一个池。接收与发送两端的余额不能各自猜测，也不能为了归还额度把快速流绑在慢流后面。固定载荷编解码只验证 31 位非零增量；在明确窗口的归属表达及重置、跨序消费的正反例之前，不将草案的池分配作为已可上线的流控规则。

[流控审查](../protocol/boreas-next-credit-review.zh-CN.md) 建议按流类型分开连接额度，禁止跨池借用。先实现固定容量的独立发送/接收账本：构造时预留容量，运行中只按类型返还已消费或已明确丢弃的字节，使用累计数抵御重复更新。这个账本不决定 `0x0E` 注册、握手协商、流生命周期或性能默认值。现有高延迟 CI 的 `200` 是单程延迟、约 400 ms RTT；候选 192 KiB 窗口仅有纸面上界，未过真实吞吐或内存验收。

目前 [`CONN_CREDIT`](../../crates/boreas-proto/src/next/lane_credit.rs) 已能按流类传递累计释放水位，[调度队列](../../crates/boreas-tunnel/src/next_mux_queue.rs) 则按字节和帧数隔离限额。撤销与连接控制的额度不能被业务抢占；暂不可写的队首不会在同一轮反复被选择。若已经开始写帧却未完整提交，队列永久停止后续选择，调用方须关闭该连接，避免把下一帧插进未完成帧。

撤销[内存索引](../../crates/boreas-pki/src/next_revoke_index.rs) 可对已验证事件分类，区分有缺口的高水位、重复、冲突和新事件。接线时必须在同一受控事务内预检、持久记录并应用；如持久化后应用失败，冻结对应接入并重放重建，不得重复写、丢弃记录或发送成功 ACK。索引满即拒绝，不丢弃尚未被可信检查点覆盖的历史；没有缺口只代表本地索引连续，不证明全网撤销已同步。

[路由规划器](../../crates/boreas-tun/src/next_route_plan.rs) 只对调用方已授权且明确接受的 IPv4 前缀生成建议，不安装默认路由，不将 `advertise` 当作本机转发，也不会删除同一网络另一实例拥有的路由。执行层仍须提供完整受保护网段、对比实时系统路由与实际所有权，并原子处理替换；纯规划结果不证明操作系统已生效。

[静态地址账本](../../crates/boreas-pki/src/next_static.rs) 在单权威实例内禁止同一地址被同时占用，结束后须显式隔离、核对并放行；[动态租约状态机](../../crates/boreas-pki/src/next_lease.rs) 要求 ACK 才可路由，地址空闲也保留最高序号和分配者。重启时先把旧活动租约移入隔离，旧 ACK 不能解封。两者都不替代持久化、已签名分池、权限检查或跨 Core 一致性验收。

[入网事务核心](../../crates/boreas-pki/src/next_enroll.rs) 将受信调用方提交的请求、公钥指纹、预留名额和已签发结果关联。邀请到期不再签发新身份，响应丢失只在有限窗口内返回既有结果。是否已验证邀请与 PoP、是否已持久化精确签名字节、是否有单一签发方，以及失败或重启后如何恢复，均须由运行时负责，本模块未实现。

## 关键集成检查

- **首轮节点验收**：用一 Core 一 Edge 验证 v3 后的 Core/Edge 接入职责，不引入端到端静态配对模式；分别跑 Direct、WSS 的认证、Attachment、地址确认/分配与双向流量。验收 WSS Edge 主动 Ping、Core 只应答、默认与自定义间隔、Pong 配对和重连后的定时器；下一轮用多节点检验 Core–Core 的独立周期、传播与故障切换。
- **跨层绑定**：配置中的网络根和目标 Core 进入经过验证的握手；本次会话的认证主体进入接入与地址状态机；业务和路由消费当前授权世代，不从地址或 URL 反推权限。Core 的跨网络或越权事件不得进入撤销账本。
- **单一实现**：Direct/WSS 只有外层适配不同；后续协议状态机、信任、服务、配额和错误处理一致。测试必须分别在仅 Direct、仅 WSS、双监听配置运行，并检查无其他节点监听入口及 Edge 无业务监听。
- **可用性不能牺牲正确性**：失去权威状态时，不允许两个分区都接纳同一静态地址；禁止将超时或缺失 ACK 视为成功。关闭、撤销、重连与换 Core 后，以新授权为起点重新验证，旧状态不能续命。
- **部署与安全同时验收**：在同一单文件 Edge 配置中更换 `endpoint`；动态与静态的结构差异是可选 `address`。Core 的同一逻辑配置在单文件和目录中哈希相同；证明诊断不输出密钥、邀请或其解析错误原文。
- **检测范围和证据**：提交前仅做 Rust 语法/格式、脚本与工作流静态检查及人工审查，不做本地编译。GitHub Actions 的真实节点、协议负例、各项验收和制品必须记录运行 ID、执行的 SHA 和配置。`skipped`、取消、与候选无关的旧运行均不算通过。

## 合并及预发行条件

1. 完整候选推送开发分支并用 PR 核对差异。在同一候选上检查适用的 CI；路径过滤和可选手动诊断可节省重复运行，但不使用全局跳过标记关闭必需验收。
2. 当前正式低延迟 Direct、WSS 及 GSO 集成档已使用 **500 decimal Mbps**；不以作业中的 `gigabit` 内部名称当作 1000 Mbps 门槛。不降低完整性、双向或高 RTT 档的独立要求。如新增门槛，应明确每个 runner profile、样本组合与失败判定，不靠型号猜测判定 CI 成功。
3. 只有适用检查全部通过才合并；检查合并后的 `main` 构建与必需验收。最后使用仓库正式发布 workflow 在 `main` 发 `-pre.N`；执行前重新确认下一个未占用版本和当前 `main` SHA，结束后验证 GitHub Release 标记为 prerelease 且标签指向已验收的合并提交。不得以工作分支制品或 pre17 日志代替该证据。

### 开发检查点（不是发布验收）

- `26fdba1`：Linux TUN、互操作、依赖工作流成功；[快速检查](https://github.com/Lanlan13-14/Boreas/actions/runs/47616367496) 发现测试中的类型复杂度与未知字段路径断言，未通过。
- `4344275`：[快速检查](https://github.com/Lanlan13-14/Boreas/actions/runs/47617087843) 的 Linux 与 Windows Rust 测试步骤成功，两个 Clippy 步骤失败，不能把该检查点标为全绿。[OpenSSL 集成作业](https://github.com/Lanlan13-14/Boreas/actions/runs/47617090477/job/145979606202) 明确记录 `next_channel_exporter_matches_on_both_ends_and_binds_context_and_connection ... ok`；CLI 步骤仍因 Clippy 失败，单个探针不能替代整项验收。探针未校验 NetworkRoot 或目标 Core，未完成匿名/入网。
- `8f3fbd4`：[Linux TUN](https://github.com/Lanlan13-14/Boreas/actions/runs/47622296680) 和 [原生设备矩阵](https://github.com/Lanlan13-14/Boreas/actions/runs/47622296688) 通过；两平台工作区检查发现了测试夹具和流 ID 的 lint 问题。`5245892` 的[工作区复测](https://github.com/Lanlan13-14/Boreas/actions/runs/47622604639) 中，Linux、Windows Rust 测试、锁文件与工具作业均成功；Clippy 仅剩迁移测试中四个常量断言的检查，待下一提交验证。

- `220fdcf`：[工作区检查](https://github.com/Lanlan13-14/Boreas/actions/runs/47628612782) 的 Linux、Windows 单测以及锁文件和工具检查通过；两平台 Clippy 未通过。随后修正了这些告警，并新增 WSS 写入在 `WouldBlock` 后重试不重复发帧的回归用例，等待同一候选复测。

目前没有新版完整运行时、真实业务吞吐或预发行证据。Direct 心跳调度已接到帧级测试，但仍需由真实会话驱动消费；Core 接受 Edge 的内层认证目前只可使用测试夹具，不能作为生产接入。

[`rust-tls` 工作流](../../.github/workflows/rust-tls.yml) 已为同仓库的非草稿 `work/boreas-next` → `main` PR 接入基线的六个功能用例及 Direct/WSS/GSO/高延迟验收；汇总必须看到各项实际成功。静态检查了触发条件及其 shell 脚本，未运行 GitHub Actions。该接线只加上现有功能的合并前回归门，不能代替尚未实现的 v4 验收矩阵。
