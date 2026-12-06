# Boreas Next Phase A：生命周期对象与事务契约（设计稿）

- 状态：**Phase A 设计稿，未实现，不是协议冻结，不是运行时启用，也不是安全验收。**
- 基线：GitHub `main` / `8bde51f5`（本文件只新增文档，不修改代码或其他文档）。
- 对应提案：`Boreas-Next-Architecture-Proposal.zh-CN.md` §6、§7、§7A、§8、§9、§10、§11、§14–§16。
- 规范用语：**必须**（MUST）、**不得**（MUST NOT）、**应当**（SHOULD）、**可以**（MAY）。本文中的字段表、状态机、提交点和负例是 Phase A 的实现契约；没有一行代码因为本文存在而已经实现。
- 安全边界：本文只使用仓库已有的密码学原语（Ed25519、ML-DSA-65、SHA-256、BWG3/TLS 传输原语、现有 canonical CBOR 编解码与签名域分离模式）。**不引入新的密码算法、曲线、KDF、隐蔽扫描或漏洞利用设计。** 所有“新”对象都是新语义和新域，不是对旧对象的重新解释。

---

## 0. 结论先行

Phase A 需要冻结的不是“更多字段”，而是七个可判定的绑定：

1. **长期主体**（`DeviceIdentity` / `GroupCredential`）与 **identity generation**；
2. **接入授权**（`AccessAuthorization`）与 **access epoch**；
3. **当前接入**（`AttachmentGrant`）与 **session**、**target Core generation**、**前代 attachment**；
4. **静态地址**（`StaticAssignment` + 锚点 Core 的 `StaticUsePermit`）与 **anchor fencing**；
5. **动态地址**（`AddressPoolGrant` + `AddressLease`）与 **allocator epoch**、**commit/ACK/隔离/重启**；
6. **路由**（`RouteOwnership` + `RouteGrant` + 本地 `RouteInstall`）与 **授权交集/所有权/回滚**；
7. **撤销**（`RevocationEvent` + `RevocationAck` + 持久账本）与 **跨 Core 去重/乱序/显式恢复/离线对账**。

ENROLL 不属于上述普通客户端绑定：它是 `ENROLL_ONLY` 受限会话，只完成可信 Core 通道验证与邀请事务，不授予 ATTACH/ADDRESS/BUSINESS/REVOKE；凭据成功返回后必须关闭并由客户端重新连接（§2.4.2、§9.0）。Core–Core 撤销不使用 Edge ATTACH（§2.4.3）。

这七个绑定共同保证：静态地址不绕过认证，组 PoP 不冒称单设备，动态池分区不双占，静态地址分区不双占且不假装可用，撤销不被旧 epoch 或旧队列复活，邀请不泄密且计数不超发，自动路由不因“Core 推送”或“本机愿意”而越权。

> 重要：现有仓库中没有任何组件已经完整实现上述语义。第 2 节逐项列出“可复用的验证原语”和“不可直接等同的新语义”。

---

## 1. 范围、非目标与全局不变量

### 1.1 本文冻结的范围

- 对象族：身份、组、接入授权、Attachment、Session 派生、静态分配、静态使用许可、地址池、地址租约、路由所有权、路由 Grant、撤销事件、撤销 ACK、邀请记录、入网回执。
- 事务：接入提交、静态许可、动态租约、撤销本地执行与传播、显式重新授权、离线对账、邀请声明/签发/交付/恢复、路由安装/回滚/清理。
- 验收：正向路径、负例路径、崩溃点、分区矩阵和资源上限。

### 1.2 非目标

- 不在本文定义新的密码算法、密钥封装、匿名凭证、零知识证明或后量子新方案。
- 不在本文定义 ENROLL 的具体握手、帧格式、stream id 或首次连接信任引导；这些属于会话/传输契约和独立的 bootstrap 安全设计。
- 不把现有 `StatusSnapshot.revocations`、`status.state` 或 `AuthorityRevocation` 直接当作新版跨 Core 即时撤销通道。
- 不把现有 TUN 适配器当作路由管理器；它们目前只管理设备/MTU，不安装地址或路由。
- 不承诺“全网已生效”。任何管理输出必须区分“本 Core 已 fence”“已收到 ACK”“未确认”。
- 不设计任何绕过扫描检测、隐藏流量、规避审计或利用漏洞的机制。

### 1.3 全局不变量（Phase A 必须逐条可验收）

| 编号 | 不变量 | 判定点 |
|---|---|---|
| I-1 | 两个入口之外不存在普通节点业务/控制所必需的第三个监听端口 | 传输层/监听配置 |
| I-2 | 匿名流永远不能升级为设备/组身份，也不能读取私有目录 | 流认证状态机 |
| I-3 | 静态地址与 DHCP 都不绕过当前 Core 的凭据认证与 Attachment | 接入提交检查 |
| I-4 | 过期 Status/Attachment 不因重发、保活、新 TCP 或静态地址而延长 | 新鲜度交集 |
| I-5 | 地址不证明身份；地址所有权只来自有效 `StaticUsePermit` 或 `AddressLease` | 地址状态机 |
| I-6 | 相同 `GroupCredential` 的客户端不得共享 SessionID、地址所有权或业务流 | 组会话派生/许可 |
| I-7 | 一个流认证成功不代表其他流自动获得任意操作权限 | 每流操作域 |
| I-8 | locator、DNS、IP、HTTP Host、随机路径都不能授予成员资格 | 绑定检查 |
| I-9 | 邀请次数只在持久事务边界原子消耗；响应丢失不得产生第二个身份 | 邀请状态机 |
| I-10 | 邀请、设备身份、Session、Attachment、AddressLease 的有效期相互独立 | 有效期交集 |
| I-11 | 新路由安装不改变数据面 ACL；系统路由可被本机策略进一步收窄 | 路由安装事务 |
| I-12 | 程序只清理自己拥有且仍匹配的网络对象 | 所有权 cookie |
| I-13 | 长期身份有效不等于旧会话有效；重连使用新随机数、新 Session、新密钥 | 会话派生 |
| I-14 | 共享组明确放弃单设备精确归因和独立吊销 | 组对象字段 |
| I-15 | 多 Core 分区期间不得出现同一地址被两个活跃会话同时拥有 | 池/锚点 fencing |
| I-16 | 每个 Core 都能经 NetworkRoot 授权撤销任意 Edge | 撤销授权范围 |
| I-17 | 在线 Core 收到有效撤销后立即本地执行，不等周期发布/TTL | 撤销提交点 |
| I-18 | `RevokeAccess` 与 `RevokeIdentity` 是不同操作，二者都不能自动恢复旧接入 | 操作枚举 |
| I-19 | Core 重启/恢复后先完整重放已验证撤销事件、重建 fence 并严格对账，再接受新 Attachment | 启动状态机 |
| I-20 | 撤销管理界面必须报告各 Core ACK；未确认不能声称全网生效 | ACK 聚合 |
| I-21 | 邀请与手工配置生成同一内部节点模型；静态/DHCP 只改地址来源，Direct/WSS 只改外层传输 | 配置归一 |
| I-22 | 普通 Edge 不得信任 endpoint 提供的任意私钥、脚本或授权对象 | 配置/链接边界 |
| I-23 | Core 单文件与目录分片归一为同一规范文档；分片不覆盖、不隐式 include、不引入不同信任语义 | 配置解析 |
| I-24 | 配置哈希不包含运行状态、邀请和撤销账本；私钥/秘密不进脱敏预览和诊断日志 | 配置摘要/日志 |
| I-25 | ENROLL 只完成可信 Core 通道验证和邀请事务，**不授予普通客户端权限**；成功返回凭据后必须关闭受限会话并由客户端重新连接 | ENROLL 状态机 |
| I-26 | Core–Core 会话不得使用 Edge ATTACH；`REVOKE` 只允许在 Core–Core 认证会话上；Edge 不得冒充 Core | 会话角色/流检查 |
| I-27 | 不允许以明文、TOFU、未知 SPKI 发现或“WSS 站点证书代替 Core 身份”的方式回退 | 传输/bootstrap 失败关闭 |
| I-28 | v4 APP 只使用新域 `AttachmentGrant`；v3 `AttachmentLease` 只复用双签/持久事务原语，不在 v4 ATTACH 出现 | 对象域/类型检查 |
| I-29 | `session_id` 必须来自已评审内层通道的跨端绑定；`transport_id` 只作关联，不得替代；无绑定不开放场景 | session 派生检查 |
| I-30 | 撤销事件与 fence 变更必须同一持久 commit；启动完整重放并重建 fence；半写/未 fsync 不视为已见，fail closed | 撤销日志/启动状态机 |
| I-31 | 静态 permit 必须持久唯一归属；旧 permit 未终止/fence 未完成不得超发；新分区不得双占 | 静态 permit 账本 |

---

## 2. 现有组件基线与复用边界

### 2.1 只读检查到的现有事实

以下事实来自本基线源码，不是提案推断：

| 现有组件 | 现在真实做什么 | 不能直接等同的新语义 |
|---|---|---|
| `crates/boreas-proto/src/authority_revocation.rs` | 独立 canonical CBOR 对象，类为 `Identity/Core/Route/Direct`；含 `subject_node_id`、`identity_generation`、`issuer_*`、`seq`、`issued_at/next_update`、`scope`；域分离签名输入；严格 round-trip 解码 | 没有 **access epoch**、**session target**、**group target**、**全局事件 ID**、**ACK**、**跨 Core 账本**、**显式重新授权引用**；`Direct` 仍需逐 grant issuer 证明 |
| `crates/boreas-pki/src/authority_revocation.rs` | 用 provisioned `IssuerRecord` + `may_issue_for_core` 验证类/范围/双签名/时间；`VerifiedAuthorityRevocation` 令牌无公开构造；保留 issuer grant 有效期 | 验证器明确**不提供**持久防重放、时钟信任或资源清理；没有 `EdgeAccessRevoker` 角色，也没有“任意 Core 撤销任意 Edge”的 scope |
| `crates/boreas-pki/src/status_store.rs` | `StatusSnapshot` 中的 bounded revocations 模型；生产 `open` 拒绝所有 revocation class；冲突可 latch；revocation 状态**不持久化**，重开只从最新 snapshot 重建 | 不能承担即时撤销通道；现有 pre17 周期约 20s、TTL 60s；快照签名并不证明各 class 的权威；不能把“收到快照”当作“本 Core 已执行” |
| `crates/boreas-pki/src/revoke_cleanup.rs` | `CleanupTable` 只删除 subject+generation 下的 **id**（TLS session id、circuit id、attachment lease id、direct grant id、route prefix id）；`Direct` 明确拒绝；不持 socket，不查签名 | 不是执行器：不会关闭活动 socket、不会清队列、不会撤地址许可、不会撤 OS 路由；不能把“表里没有 id”当作“接入已断” |
| `crates/boreas-pki/src/attachment_signer.rs` | v3 真实两方 `AttachmentLease`：Edge primary + target Core co-sign；精确 TBS；每 Edge 持久 journal；`reserve` 在签名前 fsync；同 seq 不同 TBS 拒绝；renew 保留 circuit epoch 扩展 | v3 对象；v4 APP 只复用双签/持久事务原语，不使用该对象/域/字段语义；`attach_generation` **不是** access epoch；lease 不含 session、group、static assignment、lease、route grant；不证明地址所有权 |
| `crates/boreas-pki/src/enrollment.rs` | 离线事务引擎：`PREPARED → ISSUED → DELIVERED`；CSR ML-DSA PoP + Ed25519 扩展；24h 恢复窗口；`WriterFence` 是**外部断言**；单进程 advisory lock；Windows 目录项持久性明确为 false | 不是在线 EnrollmentService；没有多 Core 原子核销；没有生产 CSR 策略默认值；邀请 bearer 目前直接比较/保存，不是新版“只存哈希、链接 fragment、Authority 单点核销”的完整语义 |
| `crates/boreas-proto/src/objects.rs` | `NodeIdentity`、`AttachmentLease`、`RouteGrant`、`DirectGrant`、`StatusSnapshot` 等候选 schema；`RouteGrant` 是 node-subject + 单 prefix + RouteAuthority | `NodeIdentity` 的 VIP/永久 slot 关系仍存在；`RouteGrant` 没有 owner core、policy epoch、session/access 绑定；旧 v1/v3 对象不得被当作 v4 新语义 |
| `crates/boreas-pki/src/management.rs` + `lib.rs` | 现有 `Authority` / `ObjectKind` / `may_issue_for_core` 映射；`AttachmentLease` 双签；replay key 按对象类别 | 没有 `EdgeAccessRevoker` / `EdgeAccessRestorer` / `AddressAuthority` / `EnrollmentAuthority` 这些新角色；直接扩展必须显式加映射，不能靠“签名有效”推断权限 |
| `crates/boreas-tunnel/src/node_runtime/attachment.rs` | Edge 发起 proposal、Core co-sign、Edge 验回包、durable ingest；active 失效时撤回 | 只覆盖当前 attachment，不含 access epoch、地址事务、路由事务、撤销账本；`tick` 失败会清本地 active，但不会驱动跨 Core 撤销 |
| `crates/boreas-tunnel/src/node_runtime/routing.rs` | `RoutePermit` 捕获 identity/attachment epoch 并在变化后要求新电路；这是**进程内**路由许可，不是 kernel route | 不是 `RouteGrant` 授权，也不是自动系统路由管理器；不能把“图里有边”当作“前缀获授权” |
| `crates/boreas-tun/src/lib.rs`、`linux.rs`、`windows.rs` | TUN 设备生命周期、MTU、包 I/O；文档明确“install no routes or addresses” | 不能作为 Phase E 的 Route Manager；没有地址/路由事务、冲突预检、回滚或退出清理 |
| `crates/boreas-tun/src/route_audit.rs` | 对调用者提供的快照做分类：默认路由、管理网段、host bits、forwarding、rp_filter、return route；不执行命令 | 只是 audit/拒绝分类，不是安装器；`AuditOk` 不是“已安装”证明 |
| `crates/boreas-crypto/src/pq_wg.rs` | TLS-less BWG3：`X25519 + ML-KEM-768`、`ML-DSA-65`、`AES-256-GCM`；`SpkiResolver` 把对端 `SHA-256(SPKI)` 解析为**预置** DER；未知 SPKI 不发现 | 不能直接为匿名/未知新凭据或 ENROLL 首连提供信任；WSS 站点证书不能替代 Core 身份；不得明文/TOFU 降级 |
| `docs/protocol/control-messages-v1.md` | `Revoke` 子类型当前只允许 `StatusSnapshot`，单签名；`Lease` 才允许 AttachmentLease 双签 | 不能把新版 `RevocationEvent` 塞进旧 `Revoke` 而宣称兼容；需要新流/子类型/版本，且旧 peer 必须明确失败而不是回退 |
| `crates/boreas-pki/src/network_policy_store.rs` | `pool_cutover` 是 **overlay network policy** 的原子切换锚点；有 source/target/approval | 不是地址池 cutover；不能把 overlay policy epoch 当作 `allocator_epoch` |

### 2.1.1 只读证据索引

以下行号用于本次审查定位，不是协议引用；文件变化后以实际内容为准。

| 证据 | 观察 |
|---|---|
| `crates/boreas-pki/src/attachment_signer.rs:96-174` | 每 Edge 一个持久 lifetime sequence；proposal 精确 TBS；Core 同 seq 不同 TBS 拒绝；无 session/access/address/route 字段 |
| `crates/boreas-pki/src/authority_revocation.rs:31-43,269-357` | 只证明对象/签名/issuer grant 窗口；明确不提供 durable anti-replay、时钟信任或资源清理 |
| `crates/boreas-proto/src/authority_revocation.rs:14-77,140-190` | 4 个 class、subject node/generation、issuer seq；没有 access epoch、session/group target、ACK、全局事件 |
| `crates/boreas-pki/src/revoke_cleanup.rs:1-30,204-268` | 只删 id 集合，不持 socket；`Direct` 明确拒绝；不是执行器 |
| `crates/boreas-pki/src/status_store.rs:2-40,371-391` | 快照 revocation 是 test-only model；生产拒绝所有 class；状态不持久化，重开只从最新快照重建 |
| `crates/boreas-pki/src/enrollment.rs:1-17,46,505-602,635-697,936-982` | 离线 journal；`PREPARED/ISSUED/DELIVERED`；24h 恢复；`WriterFence` 是外部断言；Windows 目录项持久性 false |
| `crates/boreas-tun/src/lib.rs:1-3`、`linux.rs:1-2`、`windows.rs:1-6`、`route_audit.rs:1-6` | 适配器不装地址/路由；route_audit 只分类，不执行命令 |
| `crates/boreas-crypto/src/pq_wg.rs:1-7,53,292-324` | BWG3 TLS-less；`SpkiResolver` 只把 32-byte SPKI hash 解析为预置 DER；未知 SPKI 不发现 |
| `docs/protocol/control-messages-v1.md:144-155` | 旧 `Revoke` 只承载 `StatusSnapshot`，单签名；不能装新版撤销事件 |
| `docs/protocol/boreas-next-session.md:155-176,264-273` | 匿名只 PUBLIC/EVENT；ENROLL 仅具名；ATTACH 复用旧对象；REVOKE 仅 Core–Core；与本契约的命名协调见 §2.4 |
| `docs/protocol/authority-revocation-v1.md:65,80-84,96-103` | 令牌无 durable replay；邮箱/500ms 轮询；无 peer-wide teardown、无地址/kernel route 清理 |
| `docs/engineering/boreas-next-implementation.zh-CN.md:25`（当前工作树设计稿，非 8bde51f5 基线） | 现有 BWG3 不能直接提供仅预置网络根的受限 PUBLIC/ENROLL/首连；独立安全设计前不开放 |

### 2.2 可直接复用的验证原语（不新写密码算法）

| 原语 | 复用方式 | 复用边界 |
|---|---|---|
| canonical CBOR 编解码 | 新对象采用同样的“无符号整数 key、升序、最短整数、严格 round-trip”规则 | 新对象使用**新域和新 object type**，不复用旧 `objects::ObjectType` 判别值 |
| Ed25519 + ML-DSA-65 双签名 | 所有授权对象都要求两者对同一 `signature_input` 验证；沿用 `Verifier::new_without_digest` | 不引入第三种签名算法；不把“只有 TLS”当作管理对象签名 |
| 域分离签名输入 | `DOMAIN || u16(version) || u8(object_type) || u64(len) || TBS`，与 `AuthorityRevocation::signature_input` 同构 | 每个对象族独立 `DOMAIN`；跨域重放必须失败 |
| issuer record / root authorization 验证 | 复用 `ManagementTrust` 的 key 解析、类型检查、重复 key 拒绝；复用 `VerifiedIssuerAuthorization` 的 grant 有效期 | 新角色必须显式加入权限映射；不得用“issuer 记录里有 key”代替“该角色可签该对象” |
| journal 模式 | 复用 `runtime_publisher::journal::Journal` 的 reserve-before-sign、fsync、原子发布、同 seq 冲突拒绝 | 新账本必须定义自己的 binding 和状态，不复用旧文件格式 |
| `AuthenticatedPeer` / freshness | 复用 net/node/generation 三元组和 half-open 时间检查 | 新 access epoch 必须另存，不得从 node generation 推导 |
| SHA-256 | 只用于对象/请求/账本摘要、session id 派生、所有权 cookie | 不用于新密钥派生或新密码协议 |
| BWG3 / 外层 TLS + 双端 nonce | 复用现有传输认证；`session_id` 的输入必须包含已评审内层通道的跨端 transcript/exporter，并绑定双方 nonce；`transport_id` 另存为关联，不参与 session_id | 不能把 endpoint locator、URL、DNS、WSS 站点证书、`transport_id` 或“本地 secret + nonce”当作 Core/设备身份或跨端 session 绑定 |
| `CsrPolicy` / CSR PoP | 复用现有 ML-DSA PKCS#10 + Ed25519 扩展的候选验证路径 | 生产 OID 与在线服务仍是 Phase F 的实现项，不是本文已实现 |

### 2.3 复用依赖图

```text
proto: canonical CBOR + strict decode
        │
        ├── pki: key parsing / issuer record / root grant / dual signature
        │        │
        │        ├── trust mapping: Authority × ObjectKind × target core
        │        │
        │        └── verified tokens: no public constructor, private fields
        │
        ├── journal: reserve → fsync → publish → exact bytes
        │        │
        │        ├── attachment ledger
        │        ├── address lease ledger
        │        ├── revocation ledger
        │        └── invitation transaction ledger
        │
        └── runtime: directory / status freshness / attachment owner
                 │
                 ├── session binding
                 ├── address permit/lease
                 ├── route install
                 └── queue fencing
```

> 结论：可以复用“怎么验签、怎么持久化、怎么防同 seq 分叉”，但不能复用“旧对象已经代表新语义”。每个新对象都必须有独立域、独立 object type、独立权限映射和独立负例。

---

### 2.4 与会话/传输契约的边界（强制，避免两套语义）

本文件**不定义**帧、stream id、HELLO/AUTH/AUTH_RESULT、流优先级、stream 状态机或会话关闭语义；这些归 `docs/protocol/boreas-next-session.md`。本文件只定义签名对象、绑定字段和事务提交点。若两份文档出现冲突，按以下顺序处理，并在 Phase A 冻结前消除，**不得两套并存**：

1. 传输、帧、stream、会话状态、HELLO/AUTH/ATTACH 承载顺序 → **会话契约优先**；
2. 对象字段、签名域、authority 映射、地址/路由/撤销语义、事务提交点 → **本契约优先**；
3. 任何对象命名或“是否新造对象”的分歧 → 以 §2.4.4 的 v4 裁定为准，并将会话文档同步到同一对象；不得两套并存，不能靠实现时猜。

#### 2.4.1 当前传输事实（不得夸大）

- 主线 Hop/Direct 使用 TLS-less BWG3（`crates/boreas-crypto/src/pq_wg.rs`）：`BWG3` magic、X25519 + ML-KEM-768、ML-DSA-65 签名；两端都通过 `SpkiResolver` 把对端 32 字节 `SHA-256(SPKI)` 解析为**预先已知**的 SPKI DER。未知 SPKI 不会从线上被发现或学习。
- `docs/engineering/boreas-next-implementation.zh-CN.md` 已明确：WSS 站点证书不能替代内层 Core 身份；仅预置网络根的受限 PUBLIC/ENROLL/首次连接不能由现有 BWG3 身份解析直接提供；在独立安全设计和负例覆盖就绪前，不开放这些运行时路径。
- 因此：**不得**宣称现有 BWG3 已支持匿名或未知新凭据；**不得**用“先明文、后升级”“TOFU 接受未知 SPKI”“WSS 证书即 Core 身份”等方式补洞。

#### 2.4.2 ENROLL 是受限会话，不是普通客户端

任何 ENROLL 承载（无论 Direct 还是 WSS）都必须处于 `ENROLL_ONLY` 状态，并满足：

1. **不是匿名**：客户端必须证明持有本次邀请的 secret 和本地新生成的 enrollment claim 私钥；服务端必须证明自己是 NetworkRoot pin 所授权的目标 Core（签名身份 + endpoint 绑定），不能只靠 WSS 站点证书、DNS 名称、IP 或随机路径。
2. **只完成可信 Core 通道验证 + 邀请事务**：允许 ENROLL 请求/响应，以及为刷新 Roots/Policy/Status 所必需的只读 PUBLIC；**不得**授予 ATTACH、ADDRESS、BUSINESS、REVOKE、CONTROL 写操作或任何普通客户端能力。
3. **不产生普通身份**：ENROLL_ONLY 会话没有普通 DeviceID/GroupID 权限；若会话契约要求“具名”，只能使用本次邀请专用的临时 enrollment 身份/claim key，不得把长期 DeviceID/GroupID 或普通 `node_id` 赋予它，也不得让它进入目录、Attachment、地址、路由或业务流；不得把“ENROLL 通过”当作“已入网”。
4. **成功后关闭并重连**：服务端在返回签名身份/组凭据后必须终止该受限会话（正常 GOAWAY/关闭）；客户端必须本地验签、持久化，然后建立**全新连接**，以新的长期凭据完成正常 AUTH + ATTACH。不得在同一条 ENROLL_ONLY 会话上原地升级、继承 stream/session_id/密钥或直接开业务。
5. **匿名不可开 ENROLL**：`ESTABLISHED_ANON` 只能 PUBLIC/EVENT；ENROLL 必须被拒绝，不能通过匿名会话补认证。
6. **失败关闭**：不能建立可信 Core 通道、pin 不匹配、Core 签名/世代不匹配、邀请无效或 PoP 失败时，必须拒绝并关闭；不得回退为明文、未认证明文、未知 SPKI 或未配置 Direct。

> **阻塞项**：当前 BWG3 的 SPKI 解析要求两端预先知道对端 SPKI，不能直接为“只有 NetworkRoot pin 的新客户端”提供 ENROLL 首连。ENROLL 的 bootstrap 握手必须作为独立安全设计（Phase A 评审）完成，并证明服务端 Core 身份、客户端 PoP、抗重放和前向保密；在此之前 ENROLL 运行时路径保持关闭。本契约只冻结“成功后必须重连、且受限会话无普通权限”的边界，不声称该 bootstrap 已存在。

#### 2.4.3 Core–Core 不使用 Edge ATTACH

- Core–Core 会话必须以 **Core 身份**完成双方认证；`REVOKE` 流只允许在 Core–Core 认证会话上承载。
- Core–Core **不得**调用 Edge ATTACH，不得为 Core 签发/接受 `AttachmentGrant`、`StaticUsePermit`、`AddressLease` 或 Edge `RouteInstall`；Core 的业务路由/邻接是另一套既有机制。
- Core–Core 若需要承载业务，只能经**单独的有效 Core 业务中继权限**使用 `BUSINESS`：该权限必须来自已认证签名目录/策略，明确 source Core、destination Core、source/dest 前缀、policy/route epoch 和有效期；它不是 Edge Attachment、不是 Edge RouteGrant，也不产生 Edge subject、地址或 E2E 身份。没有该权限时，Core–Core 只允许 `REVOKE`、目录/控制等其被授权的流，不得借 `BUSINESS` 或 Edge ATTACH 绕过。
- Edge 会话**不得**打开 `REVOKE` 流或冒充 Core；Core 也不得借用 Edge ATTACH 获取 Edge 权限。
- `RevocationAck` 由接收 Core 的 `CoreOperationalKey` 签名；它不经过 Edge ATTACH，也不把 Edge 会话当作 Core–Core 确认。
- Core–Core 的建立/认证细节归会话/传输契约；本契约只规定“不得复用 Edge ATTACH”和“REVOKE 只在 Core–Core”的权限边界。

#### 2.4.4 v4 Attachment 对象裁定

**裁定：v4 APP（新版应用协议）只使用唯一新域 `AttachmentGrant`。** 会话契约 §3.6 的“ATTACH 复用既有对象”只适用于 v3；v4 APP 的 ATTACH 流必须承载 `AttachmentGrant`，**不得**承载或接受 v3 `AttachmentLease`。会话文档正在互改，必须同步到该裁定。

- 现有 v3 `AttachmentLease` 只复用**可适配的原语**：Primary + Core CoSign 的两方签名形状、精确 TBS、签名前 reserve/fsync、同 seq 不同 TBS 拒绝、持久 journal/anti-fork。不得复用 v3 对象类型、域标签、字段语义或“旧 lease 仍是 v4 ATTACH 对象”。
- v4 `AttachmentGrant` 使用 `BOREAS-NEXT-ATTACH\0` + object type 4；v3 `BOREAS-MGMT-OBJECT`/`ObjectType::AttachmentLease` 在 v4 APP **不出现**。任何 v3 lease 出现在 v4 ATTACH 流都必须 `RST_STREAM(UNSUPPORTED_OBJECT)`/连接级拒绝，绝不降级解析。
- ATTACH 流只能承载**一个** attachment 对象；不得出现“旧 lease 可用、新 grant 另开一条流”的双轨，也不得把 v3 lease“适配”为 v4 grant 后仍保留旧对象身份。

---

## 3. 角色、签名域与对象族

### 3.1 角色表

| 角色 | 由谁授权 | 可签对象 | 范围/限制 |
|---|---|---|---|
| `NetworkRoot` | 离线根 | 根授权、Core 撤销、根级 RouteOwnership（可选） | 私钥不进入 Core/Edge；不签普通运行时 lease |
| `IdentityAuthority` | NetworkRoot 授权 | `DeviceIdentity`、`GroupCredential`；仅 `AccessAuthorization(kind=initial, epoch=1)` | scope 限定 NetworkID、Edge 角色、home Core、group 范围；**不得**签发 reauth（epoch>1），不得改根授权 |
| `AddressAuthority` | NetworkRoot 授权 | `AddressPoolGrant`、`StaticAssignment`、`RouteOwnership` | scope 限定前缀池；不得签发 lease/permit（那是 CoreOperationalKey 的职责） |
| `RouteAuthority` | NetworkRoot 授权 | `RouteGrant` | scope 限定前缀池；不得签发所有权或地址 |
| `EnrollmentAuthority` | NetworkRoot 授权 | `InvitationRecord`、`EnrollmentReceipt` | scope 限定 NetworkID、允许 Core、Edge/Group 模式、身份期限、邀请 ACL；**不得**签发 Core、不得改根授权、不得发布业务路由 |
| `EnrollmentClaimKey` | 客户端本地临时生成 | ENROLL_ONLY 的 PoP/请求签名 | 不是 Device/Group 身份；不进入目录；不授予普通客户端权限；成功交付后丢弃 |
| `EdgeAccessRevoker` | NetworkRoot 授权，每个 Core 独立 | `RevocationEvent`（`RevokeAccess` / `RevokeIdentity` / `RevokeSession`） | 作用域是 **整个 NetworkID 的全部 Edge**，不受 home Core、当前 Attachment Core、静态/DHCP、设备/组限制；只撤销，不恢复 |
| `EdgeAccessRestorer` | NetworkRoot 授权，独立于 Revoker | `AccessAuthorization(kind=reauthorization, epoch>1)` | 只做显式重新授权；不得撤销、不得复活 `RevokeIdentity`、不得跳过撤销引用 |
| `CoreOperationalKey{core_id}` | 现有 CoreOperational 授权 | v4 `AttachmentGrant` 的 CoSign、`StaticUsePermit`（仅 anchor）、`AddressLease`（仅 allocator）、`RevocationAck` | target-specific；`may_issue_for_core` 必须显式扩展；不得签别的 Core 的 lease/permit/ACK；不得用 Edge ATTACH 代替 Core–Core；不得在 v4 APP 复用 v3 `AttachmentLease` 对象 |
| `DeviceIdentity` 私钥 | 设备本地生成/持久化 | Attachment primary、device PoP、lease ACK | 不是管理 authority；不能签 route/address/revocation |
| `GroupCredential` 私钥 | 组持份者共享 | group PoP、Attachment primary（subject 必须是 GroupSession） | 不提供单设备归因；不得以 Device subject 签名 |
| `StatusSigner` | NetworkRoot 授权 | `StatusSnapshot` | 只签状态快照；不签任何生命周期对象 |

### 3.2 签名域与编码

所有新版签名对象使用：

```text
sig_input = DOMAIN_TAG
         || u16be(profile_version)       // 从 1 开始
         || u8(object_type)              // 本文件注册表
         || u64be(len(TBS))
         || TBS

signature = Ed25519(64B) AND ML-DSA-65(3309B) over sig_input
```

- 这里的“双签”指**同一签名者**的 Ed25519 + ML-DSA-65 算法双签；`AttachmentGrant` 的 Primary + Core CoSign 是**对象级两方签名**，两者不可混淆。
- 两个签名都必须覆盖**同一份精确 TBS 字节**；任何重新编码、字段替换、签名交换都必须失败。
- TBS 是 canonical deterministic CBOR：无符号整数 key、严格升序、最短整数、无 indefinite、无重复 key、无尾随字节；解码后重新编码必须逐字节相等。
- 每个对象族使用独立 `DOMAIN_TAG`；旧 `BOREAS-MGMT-OBJECT`、`BOREAS-AUTHORITY-REVOCATION`、`BOREAS-ROOT-AUTHORIZATION-CANDIDATE` 下的对象不能跨域重放。
- 时间统一为 Unix UTC 微秒，半开区间 `[not_before, expires)`；调用者必须使用可信 UTC；单调时钟只用于本地超时，不替代签名时间。
- 所有长度上限在解析前检查；先做结构检查，再做密码学验证，最后才进入状态机。

### 3.3 域注册表

**v4 只注册新域 `AttachmentGrant`（object type 4）。** v3 `AttachmentLease` 不在 v4 APP 对象表内；其类型/域不得映射为 v4，也不得与 `AttachmentGrant` 并行注册。

| 域标签（ASCII，含 NUL） | object type | 对象 |
|---|---:|---|
| `BOREAS-NEXT-IDENTITY\0` | 1 | `DeviceIdentity` |
| `BOREAS-NEXT-IDENTITY\0` | 2 | `GroupCredential` |
| `BOREAS-NEXT-ACCESS\0` | 3 | `AccessAuthorization` |
| `BOREAS-NEXT-ATTACH\0` | 4 | `AttachmentGrant` |
| `BOREAS-NEXT-ADDRESS\0` | 5 | `AddressPoolGrant` |
| `BOREAS-NEXT-ADDRESS\0` | 6 | `StaticAssignment` |
| `BOREAS-NEXT-ADDRESS\0` | 7 | `StaticUsePermit` |
| `BOREAS-NEXT-ADDRESS\0` | 8 | `AddressLease` |
| `BOREAS-NEXT-ROUTE\0` | 9 | `RouteOwnership` |
| `BOREAS-NEXT-ROUTE\0` | 10 | `RouteGrant` |
| `BOREAS-NEXT-REVOKE\0` | 11 | `RevocationEvent` |
| `BOREAS-NEXT-REVOKE\0` | 12 | `RevocationAck` |
| `BOREAS-NEXT-ENROLL\0` | 13 | `InvitationRecord` |
| `BOREAS-NEXT-ENROLL\0` | 14 | `EnrollmentReceipt` |

`BOREAS-NEXT-SESSION\0` 只用于 session id 命名空间，不是签名域。session_id 必须来自已评审内层通道的跨端绑定；`transport_id` 只作关联，见 §5.3。

### 3.4 共同信封与 subject

```text
SignedLifecycleObject {
  net_id: [16],
  object_type: u8,
  profile_version: u16,
  issuer_key_id: bstr <= 64,
  issuer_generation: u64 >= 1,
  issuer_authorization_epoch: u64 >= 1 (仅授权角色对象),
  subject: Subject,
  seq: u64 >= 1,
  not_before: u64,
  expires: u64,                     // not_before < expires
  previous_object_hash: [32]?,
  body: <object-specific>,
  extensions: [Extension]           // 仅 critical 且已知才接受
}

Subject =
  | Device { device_id: u16, identity_generation: u64 }
  | Group  { group_id: [16], group_generation: u64 }
  | GroupSession { group_id: [16], group_generation: u64, session_id: [16], instance_id: [16] }
  | Session { session_id: [16] }
  | Network
  | Core { core_id: u8, core_generation: u64 }
```

- `seq` 的含义由对象类型决定（见 §3.5），不是全局序号。
- `previous_object_hash` 只在需要前代绑定的对象中出现；`None` 只在创世/首次对象合法。
- `extensions` 不得携带替代签名、密钥、地址所有权或撤销状态的“后门”；未知 critical 扩展必须拒绝。

### 3.5 世代/epoch 语义表

| 名称 | 作用域 | 何时增加 | 旧值何时失效 |
|---|---|---|---|
| `identity_generation` | 一个 Device/Group 长期主体 | 重新签发/重新入网；相同 slot 的新身份 | 所有引用旧 generation 的 Access/Attachment/Lease/Permit/RouteInstall 立即失效 |
| `access_epoch` | 一个 subject 的接入授权 | 初次授权为 1；每次显式 reauthorization +1 | `RevokeAccess` 使 `<= revoked_epoch` 全部失效；旧 Attachment 不复活 |
| `attach_epoch` | 一个 subject 的 Attachment 序列 | 每次新 Attachment/Renewal | 新值提交后旧 Attachment 只能作为前代，不能接受新流 |
| `session_epoch` | 一个 Session 的流/密钥代 | 重密钥或重连后的新 Session | 旧 `session_id` 永久不复用；旧流全部失效 |
| `assignment_epoch` | 一个静态分配 | 初次分配、re-anchor、地址/锚点变更 | 旧 assignment 的 permit 全部失效 |
| `use_epoch` | 一个静态分配上的使用许可 | 每次 `StaticUsePermit` 签发/续期 | 旧 permit 不能再被任何 Core 接受 |
| `allocator_epoch` | 一个地址池的所有权 | 池创建、cutover、allocator 轮换 | 旧 epoch 不得再分配/续租；旧 lease 需过期/隔离 |
| `lease_epoch` | 一个 `AddressLease` 的修订 | 续租/重分配 | 旧 lease 的地址所有权失效 |
| `route_epoch` | 一个前缀/路由授权 | 路由 owner/grant 变更 | 旧 `RouteInstall` 必须撤回或拒绝数据面 |
| `policy_epoch` | 网络策略 | 策略签名对象更新 | 旧策略下的地址/路由授权需重新验证 |
| `issuer_authorization_epoch` | 一个撤销/签发授权 | 角色授权轮换 | 旧 epoch 的 revoker/issuer 事件在信任更新后必须被拒绝或标记 stale |
| `ledger_epoch` | 本地撤销账本检查点 | 每次持久提交批次 | 仅用于对账，不是授权 epoch |

**禁止的推导**：

- 不得从 `identity_generation` 推导 `access_epoch`。
- 不得从 `attach_generation`（旧 lease 的 `seq`）推导 access 权限。
- 不得从 `node_id` 推导 VIP 或地址所有权。
- 不得从 `home_core_id` 推导当前接纳 Core、地址 anchor 或路由 owner。
- 不得从 `group_id` 推导某个 DeviceID。

---

## 4. 长期主体：DeviceIdentity 与 GroupCredential

### 4.1 DeviceIdentity

```text
DeviceIdentity body {
  device_id: u16,                    // 永久 slot；不隐含 VIP
  home_core_id: u8,                  // 仅 slot 归属，不是当前 Core/地址 anchor
  role: Edge,
  ed25519_pub: [32],
  mldsa_pub: bstr,                   // ML-DSA-65
  identity_generation: u64 >= 1,
  policy_epoch: u64,
  scope: bstr <= 1024,               // ACL/角色范围，不含地址模式
}
```

签名者：`IdentityAuthority`。subject：`Device{device_id, identity_generation}`。

要求：

1. 设备私钥本地生成并持久保存；不得由 Core 生成后下发。
2. 对象不编码“静态还是 DHCP”；地址模式是 `AccessAuthorization` 的允许项与后续地址事务，不是身份字段。
3. `identity_generation` 单调；同一 slot 重新签发必须严格大于旧值，旧 generation 的 Access/Attachment/Lease/Permit 全部失效。
4. 身份有效期与 Access、Attachment、Lease 的有效期相互独立；身份有效不代表当前接入有效。
5. 身份对象不得携带业务路由、静态地址或 Core 私钥材料。

### 4.2 GroupCredential

```text
GroupCredential body {
  group_id: [16],
  group_generation: u64 >= 1,
  ed25519_pub: [32],
  mldsa_pub: bstr,
  max_concurrent_sessions: u16,
  allowed_cores: [u8],               // 空 = 全部已授权 Core
  policy_epoch: u64,
  scope: bstr <= 1024,               // 组 ACL/角色范围
}
```

签名者：`IdentityAuthority`；subject：`Group{group_id, group_generation}`。

要求：

1. 组私钥可以安装到多个客户端；服务端按 `(group_id, group_generation, session_id)` 建立会话，**不得**把所有持份者折叠成同一个 Peer。
2. 每个组客户端必须本地生成唯一 `instance_id[16]` 和独立 session 密钥；`instance_id` 不是长期身份，也不提供单设备密码学归因。
3. 组 PoP 必须证明持有组私钥，并绑定本次 session transcript；PoP 不得被重放到另一个 Core/另一个 session。
4. 组对象不得包含 DeviceID；任何 `subject=Device` 的对象用组密钥签名必须被拒绝。
5. 组吊销是组级/会话级；不得声称能精确吊销“某一台设备”。
6. 组使用静态地址时，默认 `max_static_instances = 1`；需要多实例时必须分配不同地址或使用动态池。共享同一组凭据和同一静态 IP 的多个并发实例**不得**被接受。

### 4.3 状态图

```text
Device:
UNPROVISIONED
   │ enroll/issue DeviceIdentity
   ▼
PROVISIONED
   │ authenticate + AccessAuthorization
   ▼
AUTHENTICATED
   │ AttachmentGrant committed
   ▼
ATTACHED
   │ address branch (static permit | dynamic lease)
   ▼
ADDRESS_READY ──► ACTIVE
   │                  │
   │                  ├─ disconnect/expiry ──► DISCONNECTED ──► PROVISIONED
   │                  ├─ RevokeAccess ───────► ACCESS_REVOKED
   │                  │        └─ explicit reauth ──► PROVISIONED (new access epoch)
   │                  └─ RevokeIdentity ─────► IDENTITY_REVOKED
   │                           └─ new enrollment/new generation ──► UNPROVISIONED
   └─ address unavailable ──► ATTACHED_CONTROL_ONLY (不得声称 ADDRESS_READY)

Group:
GROUP_PROVISIONED
   │ group PoP + per-session Attachment
   ▼
GROUP_SESSION_ATTACHED
   │ address branch
   ▼
GROUP_SESSION_ACTIVE
   ├─ session close ──► GROUP_PROVISIONED
   ├─ RevokeSession ──► SESSION_REVOKED (其他组会话不受影响)
   ├─ RevokeAccess(group) ──► GROUP_ACCESS_REVOKED (该 generation 的全部会话)
   └─ RevokeIdentity(group) ──► GROUP_IDENTITY_REVOKED (需重新签发组凭据)
```

**关键负例**：`ATTACHED_CONTROL_ONLY` 不是“可用”。管理/健康检查必须显示“已认证、未取得地址”，业务流必须失败；不得为了可用性伪造地址或复用旧 lease。

### 4.4 负例验收（身份/组）

| 编号 | 负例 | 期望 |
|---|---|---|
| N-ID-01 | 用旧 `identity_generation` 的 DeviceIdentity 发起 Attachment | 拒绝 `IDENTITY_GENERATION_STALE` |
| N-ID-02 | 用组密钥对 `subject=Device` 的 Attachment 签名 | 拒绝 `SUBJECT_KEY_MISMATCH` |
| N-ID-03 | 同一 `group_id` 两个会话使用同一 `session_id` | 第二个拒绝 `SESSION_ID_COLLISION` |
| N-ID-04 | 共享组凭据 + 同一静态地址两个并发实例 | 第二个拒绝 `ADDRESS_HELD`；不得分配第二个相同地址 |
| N-ID-05 | 共享组凭据声称拥有某个 DeviceID 的 ACL | 拒绝；组只能按组 ACL/会话 ACL 授权 |
| N-ID-06 | DeviceIdentity 中携带 `address=静态` 或 `mode=dhcp` 并据此跳过 Attachment | 字段不存在/被忽略；Attachment 仍必需 |
| N-ID-07 | 组凭据被复制到第三台客户端后声称“只有两台” | 协议不承诺防复制；只能按 `max_concurrent_sessions` 和组吊销处理；管理输出不得声称单设备归因 |
| N-ID-08 | 身份有效但 `policy_epoch` 过期 | 拒绝 `POLICY_EPOCH_STALE`，不因身份有效期长而放行 |

---

## 5. 接入授权、Attachment 与 Session

### 5.1 AccessAuthorization

```text
AccessAuthorization body {
  auth_id: [16],
  authorization_kind: 1 initial | 2 reauthorization,
  access_epoch: u64 >= 1,
  identity_generation: u64,
  address_modes: u8,                 // bit0 static, bit1 dynamic
  allowed_cores: [u8],               // 空 = 全部授权 Core
  policy_epoch: u64,
  revocation_refs: [[32]],           // reauth 必填；见 §8.6
  previous_auth_hash: [32]?,         // epoch=1 为 None
}
```

subject：`Device` 或 `Group`。签名规则：

- `kind=initial` 且 `access_epoch=1`：只能由 `IdentityAuthority` 在首次签发身份时同批签发；`revocation_refs` 为空。
- `kind=reauthorization` 且 `access_epoch>1`：只能由 `EdgeAccessRestorer` 签发；必须引用所有已知的、针对该 subject 且 `access_epoch < 新 epoch` 的 `RevokeAccess` 事件；`previous_auth_hash` 必须匹配当前/已知的上一份授权。
- `EdgeAccessRestorer` **不得**签发 `kind=initial`；`IdentityAuthority` **不得**签发 `kind=reauthorization`。
- `address_modes` 只表示“允许尝试哪种地址事务”，不证明地址所有权；静态仍需要 `StaticUsePermit`，动态仍需要 `AddressLease`。
- `allowed_cores` 为空表示“所有当前被 NetworkRoot/策略授权的 Core”，不表示“任意 locator”。

### 5.2 AttachmentGrant

**v4 唯一裁定（见 §2.4.4）**：v4 APP 的 ATTACH 流只承载 `AttachmentGrant`；不得出现、解析或适配 v3 `AttachmentLease`。v3 lease 只复用双签形状、精确 TBS、reserve-before-sign、持久 journal/anti-fork 等原语，不复用对象身份/域/字段语义。

```text
AttachmentGrant body {
  attachment_id: [16],
  session_id: [16],                  // 必须等于 §5.3 的跨端通道绑定值，不是本地派生
  identity_generation: u64,
  access_epoch: u64,
  attach_epoch: u64 >= 1,
  target_core_id: u8,
  target_core_generation: u64,
  transport_id: [16],                // 仅关联；非零；不授予身份/权限
  client_nonce: [16],                // 非零
  server_nonce: [16],                // 非零
  transport: 1 Direct | 2 Wss,      // 仅记录，不作为信任
  predecessor_attachment_hash: [32]?,// 同 Core renewal 必需；跨 Core 尽量携带
}
```

subject：`Device` 或 `GroupSession`。签名者：

1. 主体 primary：Device 私钥或 Group 私钥；
2. 目标 Core co-sign：`CoreOperationalKey{target_core_id}`。

提交条件（全部满足）：

- `DeviceIdentity`/`GroupCredential` 当前、未过期、未 `RevokeIdentity`；
- `AccessAuthorization` 当前、`access_epoch` 未 `RevokeAccess`、`address_modes` 允许后续地址分支；
- `target_core_id` 的身份当前，`target_core_generation` 与目录当前值一致；
- `session_id` 与已评审内层通道的跨端绑定值一致（§5.3），不是由 `transport_id`、本地 secret 或单侧 nonce 代替；
- `transport_id` 与当前传输关联一致，非零；它只用于关联，不参与身份/授权；`client_nonce/server_nonce` 非零且未在本 Core 重放；
- `attach_epoch` 大于本 Core 已记录的该 subject 最大值（同 Core）；同 `attach_epoch` 不同 TBS 必须冲突；
- 同 Core renewal 的 `predecessor_attachment_hash` 必须等于当前活动 attachment 的精确哈希；不匹配拒绝；
- 该 subject 的 `RevokeIdentity` 不存在；`RevokeAccess` 的 `max_revoked_epoch < access_epoch`；
- 不在 `RECONCILING`/`FROZEN` 启动状态（见 §8.7）；
- 目标 Core 的 `EdgeAccessRevoker` 账本可用；若本 Core 无法证明账本完整，拒绝新 Attachment。

**不把 transport 当信任**：Direct 与 WSS 只改外层；同一 Attachment 语义、同一认证、同一地址/路由/撤销规则。`transport_id` 只是本次传输尝试的关联标识，不是 session、不是身份、不能替代 `session_id`。WSS 失败不得静默降级到未配置的 Direct。

### 5.3 SessionBinding（运行时对象，不是签名对象）

`session_id` 是**跨端绑定值**，必须来自已评审的内层认证通道，不能由两端各自本地 secret + nonce 拼出来当作等价物。

```text
channel_binding = 已评审内层通道的 handshake transcript 哈希 / exporter
                  （BWG3 实际 transcript，或经评审的替代内层通道；两端必须得到同一值）

session_id = SHA-256(
  "BOREAS-NEXT-SESSION\0" || u16(profile_version) ||
  channel_binding || net_id || subject_hash ||
  u64(identity_generation) || u64(access_epoch) || u64(attach_epoch) ||
  u8(target_core_id) || u64(target_core_generation) ||
  client_nonce || server_nonce
)[0..16]
```

- `subject_hash = SHA-256(canonical_subject_bytes)`；`channel_binding` 必须来自**已评审**的内层认证通道，并覆盖双方认证后的实际 transcript/密钥导出。不得用 WSS 站点证书、DNS、IP 或 `transport_id` 替代。
- **禁止**用“各自本地 secret + 双方 nonce”作为 `channel_binding` 的等价替代；这不是跨端绑定。若内层通道没有经过评审的跨端绑定，**场景不开放**（fail closed），不得用 `transport_id`、单侧随机数或本地 secret 拼一个 `session_id` 继续。
- `session_id` 非零；两端独立计算结果必须相等；冲突必须拒绝，不得覆盖已有 session。
- `transport_id` 是传输尝试的关联标识（非零，连接/流日志与事务关联用），只用于关联；它**不参与** `session_id` 派生，也不参与身份、授权、撤销或地址所有权，不能替代 `session_id`。
- 运行时 `SessionBinding` 还保存：`access_epoch`、`attach_epoch`、`target_core_id/generation`、`transport`、`transport_id`、`created_at`、`expires = min(attachment, access, identity, core identity, status)`。
- 每个 stream 另带 `stream_type`、`operation_scope`、`stream_epoch`；session 认证只证明“谁”，不自动授予任意操作。高分值操作（撤销、地址、路由）必须按对象重新验证授权，不能仅凭“同 session”放行。

### 5.4 前代、重连与 fencing

```text
同 Core renewal:
  active attachment A (hash hA)
  → Edge proposes A' with predecessor=hA, attach_epoch=A.attach_epoch+1
  → Core 校验 hA 正是当前活动 A；co-sign
  → 新 A' 提交后，A 标 SUPERSEDED；旧流关闭/不再接受新流

跨 Core transfer:
  Edge 通过已评审内层通道得到新 session_id/nonce，携带 predecessor=hA（若还持有）
  → 新 Core 建立新 Attachment，但不得复用旧 Core 的地址许可/lease
  → 旧 Core 的 Attachment 由其 TTL/撤销/断连独立失效
```

- 旧 TCP、旧 SessionID、旧 Attachment、旧 E2E 密钥永不复活；重连必须新 nonce、新 session、新密钥。
- 同一 Core 的 `attach_epoch` 必须单调；回退拒绝 `ATTACH_EPOCH_REPLAY`。
- 跨 Core 分区时无法用单一日志证明“只有一个活动 Attachment”；这是已知的会话 split-brain 风险。**地址安全不依赖该证明**：静态由 anchor 单点 permit，动态由不重叠池保证。管理界面必须把跨 Core 活动会话标为“可能并存”，不得声称全局唯一。
- 不允许用 `predecessor` 指向一个已被撤销的 Attachment 来“恢复”；撤销优先。

### 5.5 状态图

```text
Attachment:
NONE
  │ propose (primary signature)
  ▼
PROPOSED
  │ target Core verifies + co-sign
  ▼
COSIGNED
  │ durable commit (exact signed bytes)
  ▼
COMMITTED
  │ Edge verifies + local durable ingest + session binding
  ▼
ACTIVE
  ├─ renew (new attach_epoch, predecessor) ──► SUPERSEDED (old) / ACTIVE (new)
  ├─ TTL/identity/access/core expiry ────────► EXPIRED
  ├─ RevokeAccess/RevokeIdentity/RevokeSession ─► REVOKED
  └─ disconnect ─────────────────────────────► NONE

Access:
INITIAL(epoch=1)
  ├─ RevokeAccess(epoch E) ──► REVOKED(<=E)
  │        └─ reauth(new epoch>E, refs) ──► ACTIVE
  ├─ RevokeIdentity ────────► IDENTITY_REVOKED (reauth 不得复活)
  └─ expiry ────────────────► EXPIRED
```

### 5.6 静态不绕过认证、组 PoP 不冒称单设备

- **静态不绕过认证**：`StaticUsePermit` 只在 `AttachmentGrant` 已提交后签发；permit 绑定 `session_id`、`attach_epoch`、`access_epoch`、`identity_generation`。没有 Attachment 的静态配置不能产生 permit；静态配置本身不是接入凭据。
- **组 PoP 不冒称单设备**：组签名只能用于 `subject=Group` 或 `GroupSession`；服务端不得把组 session 的 `node_id` 填成某个 DeviceID，也不得把组 ACL 结果写成“某设备已授权”。组会话的审计字段只有 `group_id`、`group_generation`、`session_id`、`instance_id`。
- **动态同样不绕过**：`AddressLease` 只在 Attachment 提交后申请；lease 绑定 session/access/attach；地址申请失败不得回退到“静态地址信任”。

### 5.7 负例验收（接入）

| 编号 | 负例 | 期望 |
|---|---|---|
| N-AT-01 | 只出示静态地址，不完成 Attachment | 拒绝 `ATTACH_REQUIRED`；不签发 permit |
| N-AT-02 | 用旧 `attach_epoch` 重放已提交 Attachment | 拒绝 `ATTACH_EPOCH_REPLAY` |
| N-AT-03 | 同 `attach_epoch` 不同 TBS 的第二个 proposal | 拒绝 `ATTACH_FORK`，不得自动选一个 |
| N-AT-04 | 同 Core renewal 的 predecessor 指向另一 subject/旧 attachment | 拒绝 `ATTACH_PREDECESSOR_MISMATCH` |
| N-AT-05 | `target_core_generation` 是旧 generation | 拒绝 `CORE_GENERATION_STALE` |
| N-AT-06 | `session_id` 与派生值不一致 | 拒绝 `SESSION_BINDING_MISMATCH` |
| N-AT-07 | 两个连接复用同一 `session_id`/nonce | 第二个拒绝 `SESSION_ID_COLLISION` |
| N-AT-08 | 组 session 试图打开 Device-only 操作 | 拒绝 `OPERATION_NOT_PERMITTED_FOR_GROUP` |
| N-AT-09 | 一个流完成认证后直接调用撤销/地址管理 | 拒绝；必须按对象角色重新授权 |
| N-AT-10 | 过期 Attachment 通过 keepalive/重发延长 | 拒绝/不延长；`expires` 不变 |
| N-AT-11 | 认证后目标 Core 进入 `RECONCILING` | 不提交新 Attachment；已有会话按其 TTL 处理 |
| N-AT-12 | 跨 Core 迁移时复用旧 Core 的静态 permit | 拒绝 `PERMIT_WRONG_ANCHOR` |
| N-AT-13 | Core 以 Core 身份走 Edge ATTACH，或 Core–Core 会话申请 Attachment/Address/Route | 拒绝 `EDGE_ATTACH_FORBIDDEN_FOR_CORE`；Core–Core 只允许其自己的认证/邻接机制 |
| N-AT-14 | Edge 会话打开 REVOKE 流 | 拒绝 `REVOKE_REQUIRES_CORE_CHANNEL`；不得把 Edge 当 Core–Core |
| N-AT-15 | v4 APP 的 ATTACH 流出现 v3 `AttachmentLease`，或把 v3 lease“适配”后继续当 v4 对象 | 拒绝 `UNSUPPORTED_OBJECT`；v4 只接受 `AttachmentGrant` |
| N-AT-16 | 用 `transport_id` 或“双方本地 secret + nonce”代替 `session_id`/跨端通道绑定 | 拒绝；场景不开放；无已评审内层通道绑定即 fail closed |

---

## 6. 地址：静态分配、静态许可与动态租约

### 6.1 地址对象

#### 6.1.1 AddressPoolGrant

```text
AddressPoolGrant body {
  pool_id: [16],
  cidr: bstr,                        // IPv4 /8..=/32 或 IPv6 /48..=/128，host bits 0
  owner_core: u8,
  allocator_epoch: u64 >= 1,
  excluded_static_assignments: [[32]], // 静态分配对象哈希，必须从池中排除
  previous_pool_hash: [32]?,
}
```

签名者：`AddressAuthority`；subject：`Network`。要求：

- 同一个 `(cidr, pool_id)` 只能有一个当前 owner；两个 owner 重叠必须拒绝，不得“先到先得”。
- 池不得覆盖管理网段、静态预留或已分配的静态地址。
- `allocator_epoch` 增加后，旧 epoch 不得再分配/续租。

#### 6.1.2 StaticAssignment

```text
StaticAssignment body {
  assignment_id: [16],
  address: bstr,                     // 4 或 16 字节
  prefix_len: u8,
  identity_generation: u64,
  anchor_core: u8,                   // 唯一可签发 StaticUsePermit 的 Core
  anchor_generation: u64,
  assignment_epoch: u64 >= 1,
  max_instances: u16,                // 设备默认 1；组静态默认 1
  reservation_key: [16]?,            // 管理侧关联键，不是秘密
  previous_assignment_hash: [32]?,
}
```

subject：`Device` 或 `Group`。签名者：`AddressAuthority`。

- `anchor_core` 是该地址当前唯一允许签发使用许可的 Core；**不是**“home Core”。
- `max_instances=1` 时，同一地址同一时刻只能有一个 ACTIVE `StaticUsePermit`。
- 静态分配地址不得进入普通动态空闲池；`AddressPoolGrant` 必须显式排除。

#### 6.1.3 StaticUsePermit

```text
StaticUsePermit body {
  permit_id: [16],
  assignment_id: [16],
  assignment_epoch: u64,
  identity_generation: u64,
  access_epoch: u64,
  attach_epoch: u64,
  session_id: [16],
  instance_id: [16]?,                // 组实例
  use_epoch: u64 >= 1,
  target_core_id: u8,                // 必须 = anchor_core
  anchor_generation: u64,
  predecessor_permit_hash: [32]?,
}
```

签名者：`CoreOperationalKey{anchor_core}`。提交条件：

- `target_core_id == StaticAssignment.anchor_core`；
- `assignment_epoch` 是当前值，未被 re-anchor/撤销；
- `session_id/attach_epoch/access_epoch/identity_generation` 与当前 Attachment 完全一致；
- 若已有 ACTIVE permit：只有同一 session 的 renewal 且 `use_epoch` 更大、`predecessor_permit_hash` 匹配才可替换；否则拒绝 `ADDRESS_HELD`；
- `max_instances` 必须按 assignment 计数，不得按 Core 本地“看起来空闲”计数。

#### 6.1.4 AddressLease

```text
AddressLease body {
  lease_id: [16],
  pool_id: [16],
  address: bstr,
  prefix_len: u8,
  identity_generation: u64,
  access_epoch: u64,
  attach_epoch: u64,
  session_id: [16],
  instance_id: [16]?,
  allocator_core: u8,
  allocator_epoch: u64,
  lease_epoch: u64 >= 1,
  previous_lease_hash: [32]?,
  ack_deadline: u64,                 // 绝对 UTC 微秒；提交时写入
}
```

签名者：`CoreOperationalKey{allocator_core}`。subject：`Device` 或 `GroupSession`。

- 地址必须属于该 `pool_id`，池 owner/allocator epoch 当前；
- `session_id/attach_epoch/access_epoch/identity_generation` 与当前 Attachment 一致；
- `lease_epoch` 单调；续租产生新对象，旧对象失效；
- **ACK 前不发布可路由所有权**；ACK 前地址只在 allocator 账本中为 `COMMITTED`，不得为该地址安装路由或对外宣称可用。

### 6.2 地址状态机

```text
FREE
 ├─ static: AddressAuthority assignment ──► RESERVED(static)
 └─ dynamic: ALLOCATE ────────────────────► COMMITTED(dynamic)

RESERVED(static)
 ├─ anchor issues permit ──► ASSIGNED ──► ACTIVE
 ├─ re-anchor/assignment expiry ──► FREE (only after old permit gone)
 └─ static conflict with active lease ──► WAIT_FOR_LEASE_END

COMMITTED(dynamic)
 ├─ ASSIGN sent; client ACK verified ──► ACTIVE
 ├─ ACK deadline expires ──────────────► QUARANTINED
 └─ client RELEASE / core REVOKE ──────► QUARANTINED

ACTIVE
 ├─ RENEW (lease_epoch+1) ─────────────► ACTIVE(new)
 ├─ EXPIRE/RELEASE/REVOKE ─────────────► QUARANTINED
 └─ session/attachment closed ─────────► QUARANTINED

QUARANTINED
 └─ 条件满足（§6.6）────────────────────► FREE
```

状态与原因必须持久化；“内存里看起来过期”不能作为回收依据。

### 6.3 并发静态 fencing（分区下不得双占且不能假装可用）

**规则 S-1（唯一锚点）**：一个 `StaticAssignment` 在任一 `assignment_epoch` 只有一个 `anchor_core`。只有该 Core 能签发 `StaticUsePermit`；其他 Core 即使能认证该设备，也**不得**为该地址签发 permit、安装地址或宣称 `ADDRESS_READY`。

**规则 S-2（许可唯一）**：anchor 对 `(assignment_id, assignment_epoch, max_instances=1)` 维护持久 `ACTIVE` permit 记录。第二个不同 session 的 permit 请求必须返回 `ADDRESS_HELD`；不得因为“第一个 session 看起来断了”而本地回收，除非有 durable close/expiry/revocation 证据。

**规则 S-3（re-anchor 需前代 fencing）**：改变 `anchor_core` 只能通过新的 `StaticAssignment(assignment_epoch+1)`：

- 必须携带 `previous_assignment_hash`；
- 必须证明旧 anchor 已不再持有 ACTIVE permit：旧 anchor 签名的 release，或旧 anchor generation 已被更新且旧 permit 已过期/撤销；
- **分区期间无法取得证明时，必须拒绝 re-anchor**，地址保持不可用；不得把“联系不上旧 anchor”当作“旧 anchor 已释放”。

**规则 S-4（不假装可用）**：如果 Edge 连到非 anchor Core，或 anchor 不可达：

- 允许完成传输认证和 Attachment（控制面可建立）；
- 地址状态必须是 `STATIC_ANCHOR_UNREACHABLE` 或 `PERMIT_WRONG_ANCHOR`；
- 不得分配一个“猜的”地址、不得复用旧 permit、不得把状态标成 ACTIVE；
- 业务必须失败并给出可分类错误；若配置允许动态，Edge 可以显式转入动态分支（新 lease），但不得把静态地址同时使用。

**规则 S-5（组静态）**：`max_instances=1` 时，同一 `GroupCredential` 的第二个并发实例即使有同一静态地址，也只能得到 `ADDRESS_HELD`。需要并发时：

- 使用不同 `StaticAssignment`（不同地址/不同 anchor），或
- 使用动态池取得每会话不同地址。

共享凭据 + 同一静态 IP 的“多实例”不可能被可靠区分；这是组模式的明确限制，不得用“instance_id 不同”绕过地址唯一性。

**规则 S-6（持久唯一归属与许可账本）**：anchor 必须维护单一 append-only `StaticPermitLedger`；`StaticUsePermit` 的签发、续期、撤销、释放、过期都是账本记录。签发前必须 fsync 记录关键状态 `ACTIVE(assignment_id, assignment_epoch, permit_id, use_epoch, session_id, instance_id, expires)`。唯一键至少是 `(assignment_id, assignment_epoch)`；组静态再加 `instance_id`；同键只允许一个 `ACTIVE` permit。**旧 permit 未进入 `RELEASED/REVOKED/EXPIRED` 且 fence 未应用时，不得签发新 `ACTIVE`，也不得超发**。不能凭内存、旧缓存或“看起来没有会话”判断空闲。

**规则 S-7（撤销通知与旧许可终止）**：permit 撤销或 assignment re-anchor 必须先在账本持久写 `REVOKED/SUPERSEDED`，再向相关 Core/Edge 发送撤销通知；接收方必须立即 fence（数据面拒绝、地址/路由撤回）。只要旧 permit 仍可能被任何 Core/Edge 使用，anchor 就不得超发新 permit；必须等到旧状态终止可证明，或旧 `use_epoch`/`expires` 已过且 fence 完成。撤销通知丢失不是“旧许可仍有效”的理由，也不是“可以发新许可”的理由。

**规则 S-8（新分区不得双占）**：分区或新 anchor 启动时，若无法读取并验证旧 anchor 的许可账本与终止状态，不得签发任何 permit，也不得宣称地址可用；状态只能是 `STATIC_FENCED_UNVERIFIED`。新分区不能靠“旧 anchor 不可达”获得地址所有权，也不能把本地 `max_instances=1` 当作全局唯一性证明。

### 6.4 多 Core 动态分池

默认：

```text
Core A: AddressPoolGrant(pool A, owner A, allocator_epoch A)
Core B: AddressPoolGrant(pool B, owner B, allocator_epoch B)
Core C: AddressPoolGrant(pool C, owner C, allocator_epoch C)
```

- 池必须不重叠；任何重叠都是配置错误，涉及的两个 Core 都必须对重叠范围 fail closed，不得各自分配。
- 每个 Core 独立分配自己的池，不需要每次分配全网共识。
- 租约携带 `allocator_core`/`allocator_epoch`；其他 Core/节点通过签名目录获得分配声明。
- 分区时，不重叠池保证两个 Core 不会把同一普通动态地址分给不同客户端。
- 一个地址跨 Core 迁移/保留不属于基础版；基础版默认“换 Core 可换地址”。需要稳定 IP 时使用静态预留；需要可迁移动态租约时必须另立全网租约登记/fencing 规则，本文不偷偷承诺。

### 6.5 租约事务：commit / ACK / 隔离 / 跨重启

```text
Client                                  Allocator Core
  │ ALLOCATE(session_id, client_nonce,
  │          preferred?, reservation_key?)
  ├──────────────────────────────────────►
  │                                       │ 1. verify session/attachment/access
  │                                       │ 2. pick address from owned pool
  │                                       │ 3. durable COMMITTED (fsync)
  │                                       │    addr removed from free set
  │                                       │ 4. sign AddressLease
  │ ◄──────────────── ASSIGN(lease) ──────┤
  │ 5. verify signature/bindings
  │ 6. durable local lease record
  │ 7. sign ACK(lease_id, lease_epoch,
  │            session_id, address, ack_nonce)
  ├──────────────────────────────────────►
  │                                       │ 8. verify ACK
  │                                       │ 9. durable ACTIVE (fsync)
  │ ◄──────────────── ACTIVE(ack) ────────┤
  │ 10. only now install address/route
```

提交点与崩溃恢复：

| 崩溃点 | 重启后行为 |
|---|---|
| COMMITTED 前 | 地址从未离开 free set；无 lease；可重新 ALLOCATE |
| COMMITTED 后、ASSIGN 前 | lease 仍为 COMMITTED；相同 session/nonce 重试返回同一 lease；超过 `ack_deadline` 进入 QUARANTINED |
| ASSIGN 后、ACK 前 | 同上；不得把地址分给第二个 session |
| ACK 后、ACTIVE 前 | 用 durable ACK 记录补写 ACTIVE；地址仍 reserved |
| ACTIVE 后 | 恢复 lease；按 expiry/renew 处理；不发布重复所有权 |
| QUARANTINED | 按 §6.6 条件回收；不得提前复用 |

**ACK 语义**：

- ACK 是客户端对 `lease_id + lease_epoch + session_id + address` 的签名确认；不是“客户端已安装路由”的证明。
- 未收到 ACK：allocator 可以幂等重发同一 lease；不得生成第二个 lease 给同一 session。
- 已提交但未 ACK 的分配必须能幂等恢复或等待明确的回收期限；`ack_deadline` 必须是签名对象字段或持久账本字段，不能只靠内存计时。

**重启与 allocator epoch**：

- 重启先加载 durable lease ledger，再接受 ALLOCATE。
- 若账本损坏/缺失，Core 不得分配该池；必须 fail closed，报告 `POOL_LEDGER_UNAVAILABLE`。
- 旧 allocator 恢复后若 `allocator_epoch` 已被新 owner 取代，不得再分配/续租；只能上报旧 lease 供隔离。
- 新 allocator 不得仅凭“地址在配置里看起来空闲”复用旧地址；必须读过旧账本或等待旧 epoch + 最大 lease TTL + quarantine 全部过去。

### 6.6 静态/动态冲突、回收与隔离

**静态与动态冲突**：新静态分配与活跃动态租约冲突时：

1. 不得覆盖/抢占；
2. 先撤销或等待旧租约失效；
3. 旧 lease 进入 QUARANTINED；
4. 隔离期 + 旧 session/route/queue 全部失效后，才激活静态；
5. 若无法等待，静态激活失败，不得把地址“借”给静态。

**地址复用条件（全部满足才 FREE）**：

- 旧 `session_id` 已关闭，或旧 `access_epoch` 已被撤销/过期；
- 旧 `lease_epoch` 已 RELEASE/EXPIRE/REVOKE；
- 旧 `RouteInstall` 已撤回或 `route_epoch` 已失效（数据面必须已拒绝）；
- 旧发送队列中该地址的条目已清空或在 dequeue 时被 fence 丢弃；
- `quarantine_until <= 可信 now`；
- 没有未决的 ACK/恢复窗口引用该 lease。

任一条件不可判定时，地址保持 QUARANTINED/RESERVED，不得回收。地址冲突检测（ARP/ND 等）只是辅助，不是权威租约账本。

### 6.7 负例验收（地址）

| 编号 | 负例 | 期望 |
|---|---|---|
| N-AD-01 | 两个 Core 的 `AddressPoolGrant` 重叠，各自分配同一地址 | 两个 Core 都拒绝重叠范围；已分配 lease 进入冲突隔离；不得双占 |
| N-AD-02 | 静态地址未从动态池排除，动态又分配同一地址 | 配置/池对象拒绝 `POOL_STATIC_OVERLAP` |
| N-AD-03 | Edge 连到非 anchor Core 却声称静态地址可用 | `PERMIT_WRONG_ANCHOR`；不安装地址/路由 |
| N-AD-04 | anchor 不可达，Edge 把旧 permit 拿到新 Core 使用 | 拒绝 `PERMIT_WRONG_ANCHOR`；状态 `STATIC_ANCHOR_UNREACHABLE` |
| N-AD-05 | 同一静态 assignment 两个 session 同时取得 permit | 第二个 `ADDRESS_HELD`；max_instances=1 时不得双发 |
| N-AD-06 | 分区中旧 anchor 未释放，新 anchor 被“自动”启用 | 拒绝 re-anchor；地址不可用，不得假装 |
| N-AD-07 | ALLOCATE 已 COMMITTED 但未 ACK，第二个 session 申请同一地址 | 第二个不得取得；等 ACK deadline/隔离 |
| N-AD-08 | ACK 丢失后客户端换 session/nonce 重试 | 拒绝 `LEASE_BOUND_TO_OTHER_SESSION` |
| N-AD-09 | allocator 崩溃后内存丢失，重启把 COMMITTED 当地址空闲 | 从账本恢复 COMMITTED；无账本则 `POOL_LEDGER_UNAVAILABLE` |
| N-AD-10 | 旧 allocator epoch 恢复后继续续租 | 拒绝 `ALLOCATOR_EPOCH_STALE` |
| N-AD-11 | 地址释放后立即复用给新 session | 拒绝；必须过 quarantine 且旧 session/route/queue 失效 |
| N-AD-12 | 静态新分配与活跃动态 lease 冲突时直接覆盖 | 拒绝；先撤销/等待/隔离 |
| N-AD-13 | `dynamic=false` 时收到 ALLOCATE/RENEW | 拒绝 `DYNAMIC_DISABLED`；静态客户端不受影响 |
| N-AD-14 | 共享组同一静态 IP 两并发实例 | 第二个 `ADDRESS_HELD`；不得按 instance_id 绕过 |
| N-AD-15 | 租约地址不属于池 / prefix host bits 非零 | 拒绝 `LEASE_OUT_OF_POOL` / `INVALID_PREFIX` |
| N-AD-16 | 租约绑定旧 attach_epoch 但 session 已 renewal | 拒绝 `LEASE_ATTACH_STALE` |
| N-AD-17 | 旧静态 permit 未 `REVOKED/RELEASED/EXPIRED` 或 fence 未完成，anchor 就签发新 permit | 拒绝 `PERMIT_SUPERSEDE_UNFENCED`；不得超发 |
| N-AD-18 | 分区新 anchor 读不到旧 anchor 许可账本/终止状态，却签发 permit | 拒绝；状态 `STATIC_FENCED_UNVERIFIED`；不得双占 |
| N-AD-19 | permit 撤销通知丢失，接收 Core 仍用旧 permit 放行 | 接收 Core 在本地撤销/fence 前不得放行；anchor 不得因通知丢失超发 |

---

## 7. 路由 Grant 与自动系统路由

### 7.1 RouteOwnership 与 RouteGrant

现有 `RouteGrant`（`ObjectType=4`）是 node-subject + 单 prefix + `RouteAuthority`，**没有** owner core、session/access 绑定或 policy epoch。新版不得把旧 v1/当前 v3 对象直接当 v4 使用；必须使用新域/新 object type。

```text
RouteOwnership body {
  ownership_id: [16],
  prefix: bstr,                      // canonical，host bits 0
  prefix_len: u8,
  owner_core: u8,
  owner_generation: u64,
  route_epoch: u64 >= 1,
  previous_ownership_hash: [32]?,
}
```
签名者：`AddressAuthority`（或 NetworkRoot）；subject：`Network`。

```text
RouteGrant body {
  grant_id: [16],
  prefix: bstr,
  prefix_len: u8,
  direction: 1 accept | 2 advertise,
  owner_core: u8,
  ownership_hash: [32],
  route_epoch: u64,
  policy_epoch: u64,
  metric: u16,
  previous_grant_hash: [32]?,
}
```
签名者：`RouteAuthority`；subject：`Device`/`Group`/`Network`（按方向）。

规则：

- `RouteGrant` 的 prefix 必须落在 `RouteAuthority` 的授权前缀池内；
- `ownership_hash` 必须指向当前 `RouteOwnership`，且 `owner_core` 一致；
- 同一 prefix 只能有一个当前 owner；两个 owner 冲突时，两边都不安装，不得“最后写入者赢”；
- `route_epoch` 单调；新 epoch 使旧 `RouteInstall` 失效；
- `RouteGrant` 不是“会话已授权”的证明；安装时还必须检查当前 session/access/address。

### 7.2 实际可安装路由 = 授权交集

```text
installable(prefix) =
    local_intent(prefix)                 // 本机配置愿意接受/发布
  ∩ signed_policy(prefix)                // 当前 NetworkPolicy 允许
  ∩ route_grant(prefix)                  // 对端/本端有效 RouteGrant
  ∩ route_ownership(prefix, owner_core)  // 前缀所有权唯一且匹配
  ∩ current_session_access(prefix)       // 当前 Session/Access/Attachment 有效
  ∩ address_ownership(prefix)           // 源地址有 permit/lease（安装源路由时）
  ∩ os_conflict_audit(prefix)            // 不与物理/LAN/管理/默认路由冲突
```

- **Core 推送路由不是客户端本机授权**；本机配置愿意接受也不是“对端有权导出该网段”的证明。
- 数据面 ACL 独立于系统路由：即使 OS 存在 `10.20.0.0/16 dev boreas0`，每个包仍要检查 Session、E2E、源地址许可、目标撤销、目的前缀授权和 epoch。
- `allow-default=false` 默认；默认路由、管理网段、可能切断 SSH 的变更必须显式开关 + 预检。

### 7.3 安装事务与所有权 cookie

```text
RouteInstall (runtime/durable, not signed) {
  install_id: [16],
  prefix, prefix_len,
  owner_core,
  route_epoch,
  session_id,
  access_epoch,
  grant_hash,
  ownership_hash,
  os_cookie: "boreas:<net_id>:<owner_core>:<route_epoch>:<install_id>",
  state: PLANNED | APPLIED | COMMITTED | ROLLED_BACK | RESIDUAL
}
```

事务：

1. **SNAPSHOT**：读取本机已安装的、带本程序 cookie 的路由/地址；不读取/不修改非 Boreas 对象。
2. **PLAN**：计算 add/remove 集合；每个对象都必须有 owner/epoch/cookie。
3. **PREFLIGHT**：调用 `route_audit` 类检查（默认路由、管理网段、host bits、forwarding、rp_filter、return route），并检查物理接口/LAN/管理地址/现有策略路由冲突。
4. **APPLY**：通过受限 helper 逐项安装；helper 只接受窄操作（创建指定 TUN、添加指定地址/前缀），不接受任意 shell/netlink。
5. **COMMIT**：持久写 `RouteInstall` + 当前 `route_epoch`；只有 COMMIT 后，数据面才把该前缀视为“可安装”。
6. **ROLLBACK**：任一步失败，按逆序删除本事务已安装的对象；**不得**“清空所有路由”恢复。
7. **EXIT**：只删除 cookie 仍匹配且 epoch 仍属于本程序的对象；cookie 不匹配则保留并报告。
8. **RESTART**：读取持久 `RouteInstall`，用当前签名 epoch 重新验证；旧 epoch 的路由必须撤回或由数据面拒绝；不盲信旧路由仍有效。

### 7.4 路由撤销与数据面边界

- Edge 被 `RevokeAccess`/`RevokeIdentity` 后：该 subject 的 `RouteGrant` 不再可作为安装依据；已安装 `RouteInstall` 进入撤回；数据面立即按 `access_epoch`/`fence_generation` 拒绝，不等待 OS 路由删除完成。
- `RouteOwnership` 的 `route_epoch` 变化：旧安装必须撤回；如果 OS 删除失败，状态 `RESIDUAL`，数据面仍拒绝，管理输出报告残留。
- 路由删除只清本程序 cookie 匹配的对象；不得删除系统或其他 VPN 的路由。
- 撤销/策略更新不得被大流量或零窗口阻塞：路由撤回是控制面优先任务，数据面用 epoch 检查先止血。

### 7.5 负例验收（路由）

| 编号 | 负例 | 期望 |
|---|---|---|
| N-RT-01 | Core 推送一个本机未接受的 prefix | 不安装；`LOCAL_INTENT_DENIED` |
| N-RT-02 | 本机接受但无有效 RouteGrant | 不安装；`GRANT_MISSING/EXPIRED` |
| N-RT-03 | RouteGrant 的 ownership_hash 指向另一 owner | 拒绝 `OWNERSHIP_MISMATCH` |
| N-RT-04 | 两个 Core 声明同一 prefix owner | 两边都不安装；`OWNERSHIP_CONFLICT` |
| N-RT-05 | 安装默认路由/管理网段/与 LAN 冲突 | 预检拒绝；不产生部分安装 |
| N-RT-06 | APPLY 第三步失败 | 回滚前两步；不留半新半旧 |
| N-RT-07 | 退出时删除非本程序创建的同前缀路由 | 禁止；只删 cookie 匹配对象 |
| N-RT-08 | 重启后旧 route_epoch 的路由仍在 OS 中 | 数据面拒绝 + 撤回/标记残留；不盲信 |
| N-RT-09 | 手工添加未授权网段路由 | 数据面仍拒绝；系统路由不授予业务权限 |
| N-RT-10 | 撤销后路由删除失败 | 数据面先拒绝；状态 RESIDUAL；持续重试；不得恢复 |
| N-RT-11 | 大流量/零窗口时撤销路由被阻塞 | 控制面优先；epoch fence 先于队列排空 |
| N-RT-12 | 同一前缀同时 accept 和 advertise 冲突 | 按方向分别校验；冲突则拒绝，不合并 |

---

## 8. 跨 Core 撤销：任意 Core 撤销任意 Edge

### 8.1 授权模型

承载边界（与会话契约一致）：`REVOKE` 流只在 **Core–Core 认证会话**上承载，绝不走 Edge ATTACH，也不由 Edge 会话发起。Core–Core 会话使用 Core 身份认证；Edge 不得冒充 Core，Core 也不得借用 Edge ATTACH 取得 Edge 权限（见 §2.4.3）。本节以下只定义 `RevocationEvent` 的授权与事务，不定义 Core–Core 握手帧。

`EdgeAccessRevoker` 由 NetworkRoot 向**每个 Core** 独立授予：

```text
EdgeAccessRevokerGrant {
  net_id,
  issuer_key_id, issuer_generation,
  authorization_epoch: u64 >= 1,
  capabilities: { RevokeAccess, RevokeIdentity, RevokeSession },
  scope: ALL_EDGES,                 // 不是 home_core 列表
  not_before, expires,
  signature: NetworkRoot (Ed25519 + ML-DSA-65)
}
```

- 作用域是 NetworkID 下全部 Edge；不得要求“目标属于本 Core”或“目标当前连本 Core”。
- 每个 Core 的 revoker key/generation/authorization epoch 独立；**不要求全局共同序号**。
- `EdgeAccessRestorer` 是独立授权，只有 `reauthorize_access` 能力；不得撤销。这样“谁都能撤销”不会变成“撤销者可自行恢复”。
- 旧 `AuthorityRevocationTrust` 的 `Identity/Core/Route/Direct` 映射不足以表达该角色；Phase A 必须新增 authority 变体、scope 变体和 `may_issue` 映射。签名验证仍复用现有 Ed25519/ML-DSA 原语。

### 8.2 RevocationEvent

```text
RevocationEvent body {
  event_id: [16],                    // 全局唯一；随机或由 issuer+seq 派生，必须非零
  operation: 1 RevokeAccess | 2 RevokeIdentity | 3 RevokeSession,
  target: Target,
  identity_generation: u64,          // 目标当前/已知的长期 generation
  revoked_access_epoch: u64?,        // 仅 RevokeAccess 必填；表示 <= 该 epoch 失效。RevokeSession 不使用该字段
  previous_authorization_hash: [32]?,// 目标上一份 AccessAuthorization 哈希
  reason: u16,
}

Target =
  | Device { device_id: u16, identity_generation: u64 }
  | Group  { group_id: [16], group_generation: u64 }
  | GroupSession { group_id, group_generation, session_id: [16], instance_id: [16] }
  | Session { session_id: [16], subject_hash: [32] }
```

签名者：`EdgeAccessRevoker`；共同信封携带 `issuer_core`、`issuer_key_id`、`issuer_generation`、`issuer_authorization_epoch`、`issuer_seq`。

操作语义：

| 操作 | 立即效果 | 长期效果 | 恢复 |
|---|---|---|---|
| `RevokeAccess` | 撤销 `access_epoch <= revoked_access_epoch` 的当前/未来 Attachment；停止新流；终止既有业务流 | 长期身份保留，但不得自动重新接入 | 必须 `EdgeAccessRestorer` 创建引用该事件的新 `access_epoch` |
| `RevokeIdentity` | 吊销长期身份及其全部 access/session/业务 | 该 `identity_generation` 永久不可用；组则整个 group generation | 只能重新签发/重新入网（新 generation） |
| `RevokeSession` | 只终止指定 `session_id`，阻止该 session 复用 | 不自动撤销长期 access；同一 subject 的其他 session 不受影响 | 可在仍有效的 access 下建立**新** session；旧 session 不复活 |

- `RevokeAccess` 绑定“被撤销的 access epoch”；即使 issuer 看到的是旧 epoch，`<= E` 的撤销仍然安全，且不会误杀已经合法 reauth 到 `E+1` 的授权（前提是 reauth 引用了该事件；见 §8.6）。
- `RevokeIdentity` 优先于任何 reauthorization；不得用新 Attachment 绕过。
- 组：`RevokeAccess(group)` 影响该 group generation 的所有 session；`RevokeSession` 只影响一个 session；`RevokeIdentity(group)` 吊销组凭据。
- 设备：`RevokeSession` 只影响该 session；`RevokeAccess` 影响该 device 的所有 session；`RevokeIdentity` 吊销设备身份。

### 8.3 本地原子执行：单一追加日志是唯一提交源

接收 Core 必须把“撤销事件”和“fence 变更”作为**同一个持久提交**，不能拆成两个可独立成功的写。本文要求单一 append-only `RevocationLog`，每个 `RevocationCommit` 记录同时包含：

- 事件精确 TBS、digest、namespace/replay key、接收时间；
- 由事件计算出的 fence delta：subject、`max_revoked_access_epoch`、`revoked_identity_generation`、目标 session/group 集合、`fence_generation+1`、permit/lease/route/queue 的失效意图；
- 前一条 commit hash。`AckStored`、执行时间和清理进度是同一日志中的后续记录，不替代提交事件或恢复 fence 所需的完整记录。

一次 append + fsync 就是**提交点**。fence 状态由重放日志重建，不是另一个可以独立写成功或独立丢失的“事件已见”状态。

流程：

1. 验证事件签名、`EdgeAccessRevoker` 授权、scope=ALL_EDGES、时间、issuer generation、`issuer_authorization_epoch`、`issuer_seq`；
2. 以 `(net_id, issuer_core, issuer_key_id, issuer_generation, issuer_authorization_epoch, issuer_seq)` 判重；已有同 digest commit 时直接复用既有 commit/ACK，不重复执行；
3. 计算受影响索引与 fence delta：subject、access_epoch、identity_generation、session_id、当前 attachment、static permit、address lease、route install、队列；
4. **原子追加 `RevocationCommit`（事件 + fence delta + prev hash）并 fsync**；这是唯一提交点，此后所有 admission 必须拒绝；
5. 应用 fence：取消目标 Session/接收通道，关闭控制/业务流，释放 E2E 会话；
6. 撤销静态 permit 或终止动态 lease（进入 QUARANTINED）；清理本机转发状态；
7. 按路由所有权撤回本机拥有的路由；删除/标记队列中目标条目；
8. 记录执行时间、断开流数、残留清理；首次成功 ACK 在完成本地 fence 后签名，将完整签名字节作为 `AckStored` 持久追加，再发送。

**崩溃/写失败规则（必须可判定）**：

- 完整 commit 已落盘、但运行时取消/清理未完成：重启必须**先完整重放所有已验证 commit、重建 fence**，再执行取消/清理；不得因为该事件“已见”而跳过执行。
- append 或 fsync 失败时，当次运行不得标记已见、发送成功 ACK 或恢复放行。重启不能猜测 fsync 是否成功：完整且重新验证的记录先重放并重建 fence；残缺、校验失败或无法确定连续性的尾部始终进入 `RECONCILING`/`FROZEN`，对账前不接受新 Attachment、不新开业务流、也不发送成功 ACK。
- **禁止**“事件记录已提交、fence 记录另写且可能缺失”的双写设计。若存储实现必须分文件，fence delta 必须作为事件记录的必需部分；缺失/不完整即视为未提交并 fail closed。不得重启后重传事件、因“已见”而跳过 fence。
- 重放幂等：同一 commit 重放多次结果相同；已执行的取消/清理可重做，不产生新授权，也不把旧 epoch 复活。

**执行边界**：

- commit（含 fence delta）是安全边界；第 5–7 步是资源清理。即使第 5–7 步因 OS/队列暂时失败，数据面也必须已拒绝，状态为 `RESIDUAL`，不得恢复业务。
- 不得为了“排空队列”而延迟 commit；不得等待下一轮 Status TTL、Attachment TTL、租约到期或路由周期。
- 大流量、流零窗口、大量数据帧不得阻塞 REVOKE 流和本地取消事件；REVOKE 使用保留容量/独立 worker，取消通过原子 epoch + 条件变量通知，不排在数据队列后面。

### 8.4 去重、乱序与冲突

判重键：

```text
(namespace) = (net_id, issuer_core, issuer_key_id, issuer_generation, issuer_authorization_epoch)
replay_key  = namespace + issuer_seq
```

规则：

| 情况 | 处理 |
|---|---|
| 同 replay_key、同精确 TBS/digest | 幂等；不重复执行；可**重传既有 ACK 的精确字节**（同 `ack_id`/digest），不得生成不同 ACK；不重复断流/计数 |
| 同 replay_key、不同 TBS | **冲突**：latch `REVOCATION_EQUIVOCATION`；冻结新 Attachment；若任一候选可解析出目标，先按保守集合 fence 当前相关会话/数据面；保留两份证据，等待运维；不得任选一个 |
| 不同 issuer_core 的相同 seq | 不同命名空间，**不是冲突**；分别接受 |
| 同 namespace 的更低 seq、该 seq 已见过 | 幂等重传；不改变状态；可重传既有 ACK 精确字节 |
| 同 namespace 的更低 seq、该 seq 未见过 | **乱序/补缺口**：必须接受并执行；不得因为本地 high-water 更高就丢弃（它可能针对另一个 subject，丢弃会漏撤销） |
| 同 namespace 的更高 seq 但中间有缺口 | 允许（有界缺口）但必须记录 `GAP`；该 namespace 在缺口补齐前视为不完整，依赖它撤销状态的新的 Attachment **必须拒绝**（保守实现可以全局拒绝）；不得声称连续 |
| issuer_authorization_epoch 低于当前已信任值，且事件是**新签发/当前事件** | 拒绝 `REVOKER_EPOCH_STALE` |
| issuer_authorization_epoch 低于当前值，且缺口补拉有可信历史承诺证明事件在授权退出前已存在，`issued_at` 在该 grant 窗口内、签名者当时有效 | 接受为历史撤销；不得因轮换丢弃已生效撤销；当前对端新落盘或旧 key 自填旧时间不构成历史承诺 |
| issuer_generation 低于当前信任值，且事件是**新签发/当前事件** | 拒绝 `REVOKER_GENERATION_STALE` |
| issuer_generation 旧，且事件满足上述可信历史承诺与当时有效窗口 | 接受为历史撤销；不得把旧 key 用于新事件 |
| 旧 Core 签名但 root 在**签发时**未授权该 Core/该 generation | 拒绝 `REVOKER_NOT_AUTHORIZED`；不能把“历史上曾授权”扩大为当前授权 |
| 目标不在 scope=ALL_EDGES | 拒绝 `REVOKER_SCOPE_VIOLATION` |

**多 Core 合并**：多个 Core 可撤销同一 Edge；不同事件合并为可交换的“拒绝集合”。重复执行幂等；到达顺序不能导致恢复。撤销集合按 `(target, max_revoked_access_epoch)` 取最大，`RevokeIdentity` 一旦出现永久优先。

**历史授权窗口 vs 当前事件授权**：

- namespace 的每个 `issuer_authorization_epoch` 有自己的 grant `[not_before, expires)`；事件的 `issued_at` 必须落在其声称 epoch 的窗口内。
- 已验证并提交的历史事件，即使该 epoch 已不是当前值，仍保持撤销效力；grant 轮换/新 key 不得让已生效的撤销“恢复”。
- 新事件必须使用**当前** epoch/window；旧 epoch 或窗口外时间签名的新事件拒绝 `REVOKER_EPOCH_STALE`/`REVOKER_NOT_VALID_AT_ISSUE`。
- 缺口补拉时，每个事件按**历史** grant 窗口和签名者历史吊销状态验证：不能因为“当前 signer 有效”就接受窗口外事件，也不能因为“当前 signer 已轮换/吊销”就丢弃在其历史有效窗口内的事件。无法判定历史有效性时保持 `RECONCILING`/fail closed。
- 不能证明历史授权、或 signer 在事件签发时已被吊销/未授权：不得把该事件当作权威撤销；不得把“现网未知 signer”或“已吊销 signer 的新事件”简单纳入。
- 历史事件只允许来自**缺口补拉且受可信先前承诺覆盖的精确字节**。需要可验证的证据证明包含该事件的摘要在相关授权截止前已经独立确认，例如切换授权时已持久确认的受信 checkpoint 与该事件的包含证明。`issued_at`、当前对端签名声称持久化、旧签发者自己在切换后签发的 checkpoint，都不能证明此前存在。历史承诺格式未冻结；证据缺失不得采信，且相应缺口仍阻止 READY。

**RevokeAccess 与 reauth 的确定顺序**：

- 任何 `AccessAuthorization(access_epoch=E)` 在存在 `RevokeAccess(max_revoked_epoch >= E)` 时无效，无论到达顺序。
- 新 reauth 到 `E+1` 必须引用它所知道的、针对 `<=E` 的撤销事件。
- 如果 reauth 先到但任一引用尚未收到并验证：只保留待验证候选，不允许接入。若后来出现的有效撤销不在此前已接受的授权引用集合中，该授权进入 `CONFLICTED`，**立即 fence 当前相关 Session/Attachment/数据面/地址/路由**，直到完成对账并取得显式新 reauth；不得静默继续。
- 如果 `RevokeAccess(E)` 在 reauth `E+1` 之后到达，且 reauth 引用了另一个撤销但未覆盖 `E`，同上冻结；撤销 `E` 永远胜过对 `E` 的授权，但不会自动杀死合法的 `E+1`，除非引用不完整。

**未引用撤销的即时动作（强制）**：只要出现任何覆盖已接受 reauth 旧 epoch 的 `RevokeAccess`，而该事件不在 reauth 的 `revocation_refs` 中：

1. 立即把该 reauth 及其派生 access 标为 `CONFLICTED`；
2. 立即 fence 当前相关 Session、Attachment、数据面、地址 permit/lease、路由；
3. 禁止新 ATTACH/新业务流；
4. 只有完成缺口对账并取得引用完整的新 reauth 才能解除；
5. 不得只冻结新 ATTACH 而让现网继续运行。

### 8.5 ACK 与“不宣称全网生效”

```text
RevocationAck body {
  event_digest: [32],
  receiver_core: u8,
  receiver_generation: u64,
  ledger_epoch: u64,
  fence_state: 1 FENCED | 2 RESIDUAL | 3 FAILED,
  executed_at: u64,
  residual_digest: [32],
  ack_id: [16],
}
```

签名者：接收 Core 的 `CoreOperationalKey{receiver_core}`。

- ACK 只证明：接收 Core 已验证、已持久、已 fence 到该事件；不证明其他 Core 的全网确认。
- `ack_id` 必须由 `event_digest + receiver_core + receiver_generation` 确定性派生（或持久保存），不得每次重传随机生成；否则无法复用同一 ACK。
- `FENCED`：`RevocationCommit`（事件+fence delta）已持久，admission 已拒绝；可能有 `RESIDUAL` 清理（路由/队列）未完成。
- `RESIDUAL`：fence 已生效，但部分资源清理未完成；ACK 仍可发送，但管理界面必须显示残留。
- `FAILED`：未能持久/未能 fence；**不得**当作已执行；发送失败 ACK 或明确错误，源 Core 必须重试/报警。
- 发起 Core 维护每个目标 Core 的 `CONFIRMED/UNCONFIRMED/OFFLINE/FAILED`；离线或未确认必须明确标记；不得显示“全网完成”。
- ACK 丢失必须可重传 `AckStored` 中的**原始签名信封**；重签同一 TBS 不保证得到相同字节。如果撤销已经提交，但在首个 ACK 持久化前崩溃，必须先重放并恢复 fence，再创建并持久化首个 ACK；旧 ACK 从未发送。日志存储异常时不发送成功 ACK，也不会因此取消已提交的撤销。后续清理状态另行报告，不覆盖已确认的 ACK。

### 8.6 显式恢复：AccessAuthorization(kind=reauthorization)

```text
新 AccessAuthorization {
  authorization_kind = 2,
  access_epoch = current_max_revoked_epoch + 1 (至少),
  previous_auth_hash = 当前/已知上一份授权哈希,
  revocation_refs = [所有已知的、针对该 subject 且 epoch <= 旧 epoch 的 RevokeAccess 事件 digest],
  identity_generation = 当前长期 generation,
  ...
}
```

接受条件（全部满足）：

1. 签名者是当前 `EdgeAccessRestorer`，授权覆盖该 subject；
2. 不存在 `RevokeIdentity` 覆盖该 `identity_generation` / `group_generation`；
3. 新 `access_epoch > max_revoked_access_epoch`（本地账本 + 事件集合）；
4. `previous_auth_hash` 与当前/已知上一份授权一致（或明确标记为首次恢复）；
5. `revocation_refs` 覆盖所有已知的、目标 subject 的 `RevokeAccess`；
6. 新 epoch 不覆盖/不跳过未知撤销：若 later 收到未引用的旧 epoch 撤销，立即将 reauth 标 `CONFLICTED`，**fence 当前相关 Session/Attachment/数据面/地址/路由**（不只是冻结新 Attachment），直到完成对账并取得显式新 reauth；等待运维，不得静默继续。

**不可恢复**：

- `RevokeIdentity` 后不能用 reauth 复活；只能新身份 generation（重新签发/入网）。
- `RevokeSession` 后不能复用旧 `session_id`；但可在有效 access 下建立新 session。
- 旧 Attachment / 旧 access epoch / 旧密文永不复活。

### 8.7 离线恢复对账：可判定条件

Core 启动状态：

```text
BOOT
  │ load durable RevocationLog + checkpoint
  ▼
LEDGER_LOAD
  ├─ corrupt/unreadable/incomplete/torn ──► FROZEN (no new Attachment)
  ▼
REPLAY
  ├─ 完整重放所有已验证 commit，重建 fence
  ├─ 有未完成的运行时取消/清理 ──► 先执行，再继续
  └─ 任一 commit 不完整/无法验证 ──► FROZEN
  ▼
RECONCILING
  ├─ conflict / 未补齐 GAP / 历史授权无法判定 ──► FROZEN 或 stay RECONCILING
  ├─ 任一已配置 peer 不可达/未严格对账 ──────────► stay RECONCILING（拒绝新 Attachment）
  └─ all conditions below true ───────────────────────► READY
```

`READY` 的可判定条件：

1. 本地 `RevocationLog` 完整：commit hash 链连续；所有已验证 commit 已重放；fence 已由重放重建；无未完成的运行时取消/清理；无 `FAILED` fence 未决。
2. **网络成员来自已认证签名目录/策略**（`CoreEndpointSet`/signed policy），不是手工配置邻居列表，也不是从 TCP/DNS/LSA/来源地址学习。peer 集合变更必须来自签名目录/策略更新。
3. 对**每一个**已配置 peer：可达并严格交换 `(namespace, high_water_seq, checkpoint_digest)`；本地 high-water 不低于 peer，重叠区间 checkpoint 一致；peer 更高时缺口已成功拉取、持久化并重放；没有未补齐 `GAP`。
4. 任何一个已配置 peer **不可达或未能严格对账**：不得进入 READY，拒绝新 Attachment/新业务授权；已有会话只按已收到事件/fence 处理。`last_successful_reconcile_utc`/年龄只能用于显示和“可用性筹备”（例如提前加载资源），**不是**“离线期间没有撤销”的证明；不得用“最近见过”推断完整。
5. 不存在 `REVOCATION_EQUIVOCATION`/`CONFLICTED`；缺口事件的历史授权/签名者历史状态均可验证；无法证明签发时授权的事件未被当作权威（签发时有效的历史事件按历史窗口接受，当前已轮换/吊销不等于历史无效）。
6. 单 Core 例外：只有已认证签名目录/策略明确声明没有其他 Core 时，本地日志完整可进入 `READY_SINGLE_CORE`；仍必须显示“无其他 Core 可对账”。不得因为本地配置删除了邻居就自封单 Core。

**重启后的行为**：

- 未 READY 前，不接受新 Attachment/新业务授权；已有连接在重启后本来就不存在（旧 TCP/Session 不复活）。
- READY 前必须先完整重放所有已验证事件并重建 fence；不得先接受 Attachment 再补 fence。
- 如果某 Core 长时间离线后恢复：它必须先向在线 Core 同步缺口并验证历史授权；只要还有已配置 peer 不可达/未严格对账，就保持拒绝新 Attachment，而不是用“最近见过”或本地时钟回拨放宽。
- 不能安全判断时保持拒绝；不得把“不可达但最近见过”当作完整，也不得把无法证明签发时授权的缺口事件纳入（当前已轮换/吊销但签发时有效的历史事件仍按历史窗口处理）。
- 撤销账本与配置分离：配置哈希不包含撤销账本；备份/恢复配置不等于恢复撤销状态。

### 8.8 撤销与数据队列/路由的执行边界

| 资源 | 撤销时必须做什么 | 不得做什么 |
|---|---|---|
| admission | `RevocationCommit`（事件+fence delta）持久后立即拒绝新 Attachment/新流/续租/路由许可 | 不得等 TTL 或周期快照；不得先写事件、后补 fence |
| 控制流 | 取消目标 Session/接收通道；关闭控制流 | 不得让控制流排在大数据队列后 |
| 业务流 | 关闭/拒绝；释放 E2E 会话 | 不得继续转发“已经在途”的目标包；fence 后 dequeue 必须丢弃 |
| 数据队列 | 标记 `fence_generation`；dequeue 校验；目标条目丢弃/计数 | 不得为排空队列阻塞撤销；不得发送已 fence 条目 |
| 静态 permit | 账本持久写 `REVOKED/SUPERSEDED` 并通知相关 Core/Edge；当前 use permit 立即 fence；地址保留但不可用 | 不得删除 StaticAssignment 本身；不得让旧 permit 复活；旧状态未终止不得超发新 permit |
| 动态 lease | 终止 lease，进入 QUARANTINED | 不得立即把地址复用给别的 session |
| 路由 | 撤回本机拥有的 RouteInstall；数据面先拒绝 | 不得删除非本机/非匹配 cookie 的路由；不得因 OS 删除失败而恢复 |
| 账本 | 先持久事件+fence，再 ACK | 不得先 ACK 后持久；不得用 ACK 代替本地执行 |

**队列条目绑定**：

```text
QueueTag {
  session_id, access_epoch, attach_epoch,
  address_permit_or_lease_epoch,
  route_epoch, fence_generation
}
```

- 入队捕获；出队逐项比较当前 fence/epoch。
- 撤销递增 `fence_generation`；旧条目在出队时丢弃并计数，不反压控制面。
- 零窗口/慢流只影响该流配额，不影响 REVOKE 保留容量。

### 8.9 状态图

```text
Revocation (per event):
RECEIVED
  │ verify signature/authority/scope/time/seq
  ▼
VERIFIED
  │ atomic append: event + fence delta + prev hash (fsync)  ← 唯一提交点
  ▼
COMMITTED（事件与 fence 同一记录）
  │ fence 由重放重建；apply cancel / permits / leases / routes / queues
  ▼
FENCED
  ├─ all clean ──► CLEANED
  └─ residual ───► RESIDUAL (data plane still denies; retry cleanup)
  │ send signed ACK
  ▼
ACK_SENT

Any step conflict/IO failure ──► FAILED / FROZEN (no new Attachment; operator action)

Per namespace:
seq:  1 → 2 → 3 …        (gaps recorded; not “continuous” claim)
same seq/different TBS  ──► EQUIVOCATION (freeze)
lower seq unseen        ──► accept + execute (reorder/gap fill)
lower seq seen          ──► idempotent; reuse existing ACK
```

### 8.10 负例验收（撤销）

| 编号 | 负例 | 期望 |
|---|---|---|
| N-RV-01 | 同 namespace/seq、不同 TBS | latch 冲突；按保守集合 fence 当前相关会话/数据面；冻结新 Attachment；保留证据；不任选 |
| N-RV-02 | 两个不同 Core 使用相同 seq | 都接受（不同命名空间）；不误判冲突 |
| N-RV-03 | 同 namespace 的更低 seq、但该 seq 未见过，在更高 seq 后到达 | 必须按乱序/补缺口接受并执行；不得丢弃（可能针对另一 subject） |
| N-RV-04 | 伪造/未授权 Core 签名 | 拒绝 `REVOKER_NOT_AUTHORIZED` |
| N-RV-05 | 合法 revoker 但 scope 只覆盖 home Core | 拒绝；必须 ALL_EDGES |
| N-RV-06 | 已 `RevokeIdentity` 的目标用 reauth 恢复 | 拒绝；只能新 generation |
| N-RV-07 | `RevokeAccess` 后客户端自动重连 | 拒绝；必须显式 reauth |
| N-RV-08 | reauth 未引用已知 `RevokeAccess` | 拒绝/冻结；不得静默恢复 |
| N-RV-09 | reauth 先到、旧 revoke 后到且未引用 | 冻结该 reauth；新 Attachment 拒绝；运维对账 |
| N-RV-10 | `RevokeAccess(E)` 与 reauth `E+1` 并发 | 撤销 E 永远杀死 E；E+1 仅在引用完整时成立 |
| N-RV-11 | 重复事件/ACK | 幂等；不重复断流/不重复计数 |
| N-RV-12 | ACK 丢失 | 重发；源端保持 UNCONFIRMED；不宣称全网完成 |
| N-RV-13 | 目标 Core 离线 | 不显示已确认；恢复后先同步账本再接受 Attachment |
| N-RV-14 | 账本损坏/checkpoint 断裂 | FROZEN；不接受新 Attachment；不“重建为空” |
| N-RV-15 | 重启后未对账就接受 Attachment | 拒绝；必须 READY |
| N-RV-16 | 任一已配置 peer 不可达/未严格对账，却进入 READY | fail closed；不把“最近见过”或年龄当完整 |
| N-RV-17 | 大流量/零窗口时 REVOKE 被阻塞 | REVOKE 保留容量优先；fence 先于排空 |
| N-RV-18 | 撤销后路由删除失败 | 数据面先拒绝；RESIDUAL；持续重试；不恢复 |
| N-RV-19 | 撤销静态设备后旧 permit 被新 Core 接受 | 拒绝 `PERMIT_REVOKED` |
| N-RV-20 | 撤销组的一个 session 导致其他组 session 被误杀 | 只杀目标 session；其他 session 不受影响（除非 RevokeAccess/Identity） |
| N-RV-21 | `RevokeSession` 被当作 `RevokeAccess` 自动恢复长期 access | 不得；session 撤销不消耗 access epoch |
| N-RV-22 | 撤销事件携带目标当前不存在的 access epoch | 仍按 `<=E` 保守撤销；不得因“epoch 不存在”丢弃事件 |
| N-RV-23 | 同 namespace 更低 seq 已见过，重复到达 | 幂等 no-op；可重传既有 ACK 精确字节；不重复断流 |
| N-RV-24 | namespace 有未补齐 GAP 时接受依赖该撤销状态的新 Attachment | 拒绝；保持 RECONCILING，不声称完整 |
| N-RV-25 | 事件已写但 fence 未完成时崩溃/写失败，重启后把事件当“已见”跳过 | 验收失败；必须从完整 commit 重放并执行 fence；不完整记录不得视为已见，期间 fail closed |
| N-RV-26 | reauth 之后出现未引用的撤销，只冻结新 ATTACH、不 fence 现网 | 验收失败；必须立即 fence 当前相关 Session/Attachment/数据面/地址/路由 |
| N-RV-27 | 缺口补拉时接受无法证明签发时授权的未知 signer 事件，或按“当前 signer 有效”接受窗口外事件 | 拒绝；按历史授权窗口/历史吊销状态验证，无法判定则 fail closed；签发时有效的历史事件仍按历史窗口接受 |
| N-RV-28 | 有已配置 peer 不可达，却用“最近见过”/年龄进入 READY 并接受新 Attachment | 验收失败；不可达/未严格对账即拒绝新 Attachment；年龄只用于显示 |
| N-RV-29 | 同 replay_key 同 digest 重传时生成不同 ACK | 验收失败；必须复用同一 `ack_id`/精确 ACK 字节 |
| N-RV-30 | 网络成员来自手工邻居配置，而非已认证签名目录/策略 | 验收失败；peer 集合必须来自签名目录/策略 |
| N-RV-31 | 旧 key 在轮换后临时新签一个自称历史窗口的旧 epoch 事件 | 拒绝；历史事件只能来自缺口补拉的持久证据，不接受在线旧 key 新签 |

---

## 9. 一次性入网：邀请事务

### 9.0 ENROLL 的受限会话边界（强制）

本节只定义邀请事务和签发对象；ENROLL 的握手/帧由会话契约与独立 bootstrap 设计定义。任何实现都必须满足 §2.4.2 的 `ENROLL_ONLY` 边界：

- 它**不是匿名会话**，也不是普通设备/组会话；它只完成“可信 Core 通道验证 + 邀请声明/PoP/交付”。
- 它只允许 ENROLL 以及刷新 Roots/Policy/Status 所需的只读 PUBLIC；**不得**授予 ATTACH、ADDRESS、BUSINESS、REVOKE、CONTROL 写操作或任何普通客户端权限。
- 成功后服务端必须关闭该受限会话；客户端必须用新得到的长期凭据**重新连接**并完成正常 AUTH + ATTACH。不得原地升级、复用 session_id/密钥或直接开业务。
- 当前 BWG3 依赖两端预先知道 SPKI，不能直接支持“只有 NetworkRoot pin 的新客户端”首连；因此 ENROLL bootstrap 是**阻塞设计项**。在独立安全设计、正负向量和实现门禁完成前，不得开放运行时路径，也不得用明文/TOFU/未知 SPKI 回退。

### 9.1 InvitationRecord

```text
InvitationRecord body {
  invite_id: [16],
  mode: 1 Device | 2 Group,
  allowed_cores: [u8],
  address_policy: {
    mode: 1 static | 2 dynamic | 3 either,
    static_assignment_id?: [16],
    pool_id?: [16]
  },
  acl_digest: [32],
  identity_not_before: u64,
  identity_expires: u64,
  not_before: u64,
  expires: u64,
  max_successes: u32,
  max_inflight: u16,
  max_concurrent_sessions: u16,
  recovery_window: u64,              // <= RECOVERY_WINDOW_US (24h)
  enrollment_authority: { core_id, key_id, generation, authorization_epoch },
  policy_epoch: u64,
}
```

签名者：`EnrollmentAuthority`；subject：`Network`。要求：

- `max_successes` 指成功绑定的**新主体数**，不是 TCP/HTTP 请求数；组模式指成功交付的组凭据份数（管理计数，不防复制）。
- `max_inflight` 限制同时 PREPARED 的事务，防 DoS；不消耗成功次数。
- `address_policy` 只给允许范围，不授予地址；静态仍需 anchor permit，动态仍需 lease。
- `allowed_cores` 空 = 全部授权 Core；邀请的**核销与签发**仍只由 `enrollment_authority` 执行。
- `recovery_window` 不得超过现有 `RECOVERY_WINDOW_US`（24h）；只能收紧，不能借恢复窗口延长邀请可用性。

### 9.2 链接语义

```text
boreas-enroll://v1/<endpoint>
  ?v=1
  &net=<net_id_base32>
  &root=<network_root_pin>
  &core=<allowed_core_hint?>
  &id=<invite_id>
  #s=<base64url(32-byte high-entropy secret)>
  #meta=<non-secret display metadata?>
```

- endpoint 可以是 `direct://IP:port` 或 `wss://domain/path`；二者走同一 Enrollment 语义，生成同一自包含 Edge TOML，只改 endpoint。但 Direct 首连必须使用已批准的 bootstrap 设计；在其不存在时 fail closed，不能因为“Direct 不需要 TLS”就退回明文。
- 链接**不得**包含：NetworkRoot 私钥、CoreOperational 私钥、任何长期设备私钥、脚本、任意授权对象。
- 邀请 secret 只放 fragment（推荐）或至少不得进入 HTTP 请求路径/查询/Referer/访问日志；fragment 不发送给服务器，客户端本地解析。
- 服务端只持久化 `SHA-256(invite_secret)`（或等价不可逆摘要），不存明文；管理员需要重发时重新签发邀请，不能从存储还原 secret。
- 客户端必须验证：协议版本、NetworkRoot pin、**目标 Core 的签名身份/世代**、WSS CA/服务器 pin（若配置）、endpoint 与签名目录/邀请记录一致。WSS 证书只证明站点，不替代 Core 身份；WSS 失败不得静默降级到未配置 Direct。

### 9.3 状态机与计数

```text
AVAILABLE
  │ claim (invite proof + PoP + exact request hash + transaction_id)
  ▼
PREPARED（占用 max_inflight，不消耗 max_successes）
  │ authority signs identity/credential + durable ISSUED
  ▼
ISSUED（原子消耗 max_successes；设置 recovery_until）
  │ delivery / client ack
  ▼
DELIVERED（结果仍可在 recovery_until 内恢复）
  │
  ├─ invite expires / exhausted / revoked ──► CLOSED / EXPIRED / EXHAUSTED
  └─ recovery_until passed ─────────────────► RESULT_GONE (success still counted)
```

规则：

1. 相同 `(invite_id, transaction_id)` + 相同 exact request hash + 相同公钥：重试返回**完全相同**的已签名结果；不得重新分配 slot 或重新签名不同 TBS。
2. 相同 `transaction_id`、不同公钥/不同请求：拒绝 `INVITE_BOUND_TO_DIFFERENT_REQUEST`。
3. 新 `transaction_id`、新公钥：若 `max_successes` 仍有余额，可作为新主体入网；否则 `INVITE_EXHAUSTED`。
4. 声明（PREPARED）与成功（ISSUED）分开记录；`max_inflight` 满时拒绝新 claim，不得挤掉已 PREPARED 事务。
5. PREPARED 截止时间为准备窗口与邀请到期时间中较早者；到期前没有持久提交 ISSUED 时，释放 inflight，但保留 transaction tombstone，不让同一 transaction 改绑不同公钥。
6. ISSUED 之后响应丢失：同一公钥/事务在 `recovery_until` 内可恢复结果；不同公钥不能抢取。
7. `recovery_until = min(issued_at + recovery_window, invite.expires + recovery_window)`；`now <= recovery_until` 可恢复既有结果。恢复窗口不能在 `invite.expires` 之后放行新 claim 或新签发。
8. 过期、撤销、耗尽必须原子判断；`fsync`/磁盘满失败不得报告成功；失败后 store 进入 poisoned/frozen，需运维。
9. 成功次数、声明、签发、交付分别记录；审计可区分“请求成功但未交付”。
10. 组模式成功计数是交付次数；组凭据复制无法在密码学上阻止，必须明确说明。

### 9.4 PoP、签发与不泄密

**设备模式**：

- 客户端本地生成 Device Ed25519 + ML-DSA 密钥。
- `EnrollmentRequest` 包含：`invite_id`、`transaction_id`、exact CSR DER（ML-DSA PKCS#10 + Ed25519 扩展）、`request_hash`、客户端 nonce。
- 服务端在**声明前**验证 CSR PoP、邀请证明、模式/角色/地址策略；通过后才 PREPARED。
- 签发结果是由 `IdentityAuthority` 签名的 `DeviceIdentity`（可能同批 `AccessAuthorization(initial)`），只在**已按 NetworkRoot pin 验证过的可信 Core 通道**内返回；客户端本地验签后才写入配置。当前 BWG3 不提供未知新凭据首连，ENROLL bootstrap 未完成前不得启用该路径。

**组模式**：

- 客户端生成安装级 `instance_id` 与临时 Ed25519 PoP 密钥；邀请证明 + PoP 通过后，服务端在**已验证可信 Core 通道**内交付 `GroupCredential`（或仅交付组会话授权，按组策略）。
- 组私钥不得出现在链接中；交付只在受保护的 ENROLL 通道内，日志/错误不得回显；不得把 WSS 站点证书当作该通道的 Core 认证。
- 组 PoP 使用组私钥对 session transcript 签名，绑定 `group_id/generation/session_id/nonce/target_core`；不得复用为 Device 签名。

**不泄密**：

- 错误码不得回显 secret/私钥/CSR 私密材料；日志 redacted。
- 邀请 secret 常量时间比较；只存摘要。
- 配置导出/诊断不包含私钥；`config show --redacted` 不泄露邀请 secret。
- 邀请链接的 fragment 不出现在普通 HTTP 请求、CDN 缓存键或访问日志。

### 9.5 多 Core 邀请

- 邀请默认绑定**一个** `EnrollmentAuthority`（core/key/generation/authorization_epoch）。
- 其他 Core 可以作为复用入口转发 ENROLL 请求，但**不得**本地核销/签发；必须由 Authority 原子执行。
- 分区时两个 Core 不得各自消耗同一邀请；只有一个 Authority 有核销权。
- Authority 故障只影响**新入网**；已有静态/动态客户端的认证、接入、续租、业务不得被拖垮。
- 转发路径必须保留 exact request hash 和 transaction id；响应必须原样返回 Authority 的签名结果；转发者不能替换 TBS/签名。

### 9.6 恢复窗口与崩溃点

| 崩溃点 | 重启后 |
|---|---|
| claim 前 | 无副作用；可重试 |
| PREPARED 持久后、签发前 | 事务仍 PREPARED；同请求可继续签发；超时释放 inflight；不消耗 success |
| 签发计算后、ISSUED 持久前 | 视为未签发；重试可重新签发同一 slot/TBS（必须确定性/同结果），不得分配第二 slot |
| ISSUED 持久后、响应前 | 同事务/同公钥可恢复精确结果；消耗已计数 |
| DELIVERED 持久前/后 | 交付标记可重放；结果仍按 recovery_until 可恢复 |
| recovery_until 后 | 结果不可恢复；success 仍计数；客户端需新邀请/新 generation |

### 9.7 负例验收（邀请）

| 编号 | 负例 | 期望 |
|---|---|---|
| N-EN-01 | 并发 N 个客户端抢 1 次邀请 | 只有一个 ISSUED；其余 `INVITE_EXHAUSTED`/`INVITE_BOUND` |
| N-EN-02 | 响应丢失后同公钥重试 | 返回完全相同结果；不新建第二个身份 |
| N-EN-03 | 响应丢失后不同公钥/不同 transaction 抢同一名额 | 拒绝；不得绕过次数 |
| N-EN-04 | 邀请过期后 claim | 拒绝 `INVITE_EXPIRED`；恢复窗口不延长新 claim |
| N-EN-05 | 邀请耗尽后 claim | 拒绝 `INVITE_EXHAUSTED` |
| N-EN-06 | 超过 `max_inflight` 的并发 PREPARED | 拒绝/排队有界；不得无界占用 |
| N-EN-07 | 同一 transaction 改绑不同公钥 | 拒绝 `INVITE_BOUND_TO_DIFFERENT_REQUEST` |
| N-EN-08 | CSR PoP 错误/算法不符/Ed25519 扩展缺失 | 拒绝；不得 PREPARED |
| N-EN-09 | `fsync` 失败/磁盘满 | 不报告成功；store poisoned；需运维 |
| N-EN-10 | 日志/错误回显邀请 secret | 验收失败；redaction 必须覆盖 |
| N-EN-11 | 邀请链接包含根/Core 私钥或脚本 | 验收失败；链接必须拒绝解析/生成 |
| N-EN-12 | WSS 失败后静默转 Direct | 拒绝；必须显式配置/用户确认 |
| N-EN-13 | Authority 离线，其他 Core 本地核销 | 拒绝；只允许转发；已有客户端不受影响 |
| N-EN-14 | 两个 Core 分区各自消耗同一邀请 | 只有一个 Authority 成功；另一个必须失败 |
| N-EN-15 | 组凭据复制到额外客户端后声称“未超发” | 协议不承诺防复制；只能按交付计数/并发会话限制；管理输出不得虚假声称 |
| N-EN-16 | 恢复窗口超过 24h 或借恢复延长邀请 | 拒绝配置/签发 |
| N-EN-17 | 签发结果被转发者替换 TBS/签名 | 客户端验签失败；不得安装 |
| N-EN-18 | 邀请记录中存明文 secret | 验收失败；只允许摘要 |
| N-EN-19 | ENROLL 成功返回凭据后，客户端不重连而直接在同会话开 ATTACH/BUSINESS | 服务端必须关闭受限会话并拒绝；客户端必须新建连接 |
| N-EN-20 | 匿名会话尝试打开 ENROLL，或 ENROLL 被当作匿名升级 | 拒绝 `AUTH_REQUIRED`/`ENROLL_REQUIRES_NAMED`；匿名不可升级 |
| N-EN-21 | ENROLL 通道只用 WSS 站点证书验证，或只凭 IP/域名接受 Core | 拒绝；必须验证 NetworkRoot-pinned Core 签名身份/世代 |
| N-EN-22 | ENROLL 首连因无预置 SPKI 而回退明文/TOFU/未知 SPKI | 验收失败；必须 fail closed，启用独立 bootstrap 设计后才可开放 |

---

## 10. 配置与启动边界（只定义生命周期相关部分）

Phase A 不展开完整 TOML，但以下输入必须存在且语义固定：

```toml
[identity]
# 私钥只从本地安全存储读取；不在配置/链接/日志中。

[addressing]
dynamic = true | false
# 静态地址来自签名 StaticAssignment；动态来自 PoolGrant。

[[addressing.pools]]
pool_id = "..."
cidr = "10.20.128.0/17"

[[addressing.static]]
assignment = "static-addresses.signed"

[routing]
accept-overlay = true
accept = ["192.168.10.0/24"]
advertise = ["192.168.2.0/24"]
allow-default = false

[enrollment]
authority = "core-1"
recovery-window = "24h"   # 不得超过现有上限
```

规则：

- 配置只描述**本机意图**；不授予身份、地址所有权、路由授权或撤销权限。
- 手工配置与邀请生成的配置必须归一为同一自包含 TOML；静态与动态的差异只应是 `address` 一行（或等价地址块），Direct/WSS 的差异只应是 endpoint。
- 配置哈希不包含运行状态、邀请事务、撤销账本；私钥/secret 不进入摘要/预览/日志。
- 单文件与目录分片必须归一为同一规范文档；分片不得覆盖、隐式 include、递归 include 或引入不同信任语义。
- 启动顺序：加载配置 → 加载长期身份/撤销日志 → **完整重放已验证撤销 commit 并重建 fence** → 连接/状态/策略更新 → 严格对账 → Attachment → 地址 → 路由 → 业务。未完成重放/对账前不得接受新 Attachment。

---

## 11. 资源预算与上限（设计默认值，实施时需测量）

| 项目 | 上限/默认 | 说明 |
|---|---:|---|
| 单个 TBS | 16 KiB | 沿用现有 `MAX_OBJECT_LEN` 量级 |
| 单对象签名信封 | 约 16 KiB + 3.4 KiB | Ed25519 + ML-DSA-65 |
| 撤销事件批量 | 64 事件 / 256 KiB | 单次 REVOKE 流帧有界 |
| `RevocationLog` 活跃 commit | 262,144 | 活跃/未过期不驱逐；过期可 checkpoint 压缩；commit 必须含事件+fence delta |
| 每 Core Attachment | 4,096 | 超出拒绝，不挤掉已提交 |
| 每 Core Session | 4,096 | 组/设备合计 |
| 每 Session 流 | 1,024 | 控制流保留独立配额 |
| 数据队列/会话 | 8 MiB | 超出 tail-drop 并计数；控制面独立 |
| REVOKE 保留容量 | 64 KiB + 1 worker | 不被业务零窗口阻塞 |
| 邀请 `max_successes` | ≤ 10,000 | 配置上限 |
| 邀请 `max_inflight` | ≤ 64 | 防 DoS |
| 邀请恢复窗口 | ≤ 24h | 现有 `RECOVERY_WINDOW_US` |
| Attachment TTL | 60s 默认 | 可配置但不得无限 |
| 动态 lease TTL | 10min 默认 | 可配置 |
| 地址隔离期 | 10min 默认 | 可配置；不得为 0 |
| 静态 permit TTL | 与 Attachment 同阶 | 不得长于 assignment |
| `reconcile_max_age` | 5min 默认 | 仅用于显示/告警/可用性筹备；超过只标记未确认，**不**授权 READY，也**不**证明离线期间无撤销 |
| ACK 重试 | 1s..30s 退避 | 无固定 SLA 声明 |
| 路由对象 | 65,536 | 超出拒绝；不静默覆盖 |

> 这些是**预算**，不是已测量性能，也不是 SLA。提案要求的毫秒级撤销目标必须在 Phase C 用真实机器测量并报告分布，不能用本文数字冒充。

---

## 12. 错误分类（稳定码）

| 类别 | 码 | 含义/动作 |
|---|---|---|
| 身份 | `IDENTITY_GENERATION_STALE` | 旧 generation；拒绝 |
| 身份 | `IDENTITY_REVOKED` | 长期吊销；拒绝，需新 generation |
| 身份 | `POLICY_EPOCH_STALE` | 策略过期；拒绝 |
| 身份 | `SUBJECT_KEY_MISMATCH` | 组密钥签 Device/反之；拒绝 |
| 接入 | `ATTACH_REQUIRED` | 未完成 Attachment；拒绝地址/路由 |
| 接入 | `ATTACH_EPOCH_REPLAY` | attach epoch 回退；拒绝 |
| 接入 | `ATTACH_FORK` | 同 epoch 不同 TBS；latch 冲突 |
| 接入 | `ATTACH_PREDECESSOR_MISMATCH` | 前代不匹配；拒绝 |
| 接入 | `CORE_GENERATION_STALE` | 目标 Core 旧 generation；拒绝 |
| 接入 | `SESSION_BINDING_MISMATCH` | session_id 与已评审内层通道跨端绑定不符；拒绝 |
| 接入 | `SESSION_ID_COLLISION` | session id 复用；拒绝 |
| 接入 | `OPERATION_NOT_PERMITTED_FOR_GROUP` | 组 session 越权；拒绝 |
| 接入 | `EDGE_ATTACH_FORBIDDEN_FOR_CORE` | Core 身份走 Edge ATTACH；拒绝 |
| 接入 | `REVOKE_REQUIRES_CORE_CHANNEL` | Edge 会话开 REVOKE；拒绝 |
| 接入 | `UNSUPPORTED_OBJECT` | v4 APP 出现 v3 `AttachmentLease` 或未知对象；拒绝 |
| 接入 | `CORE_BUSINESS_RELAY_REQUIRED` | Core–Core 无单独中继权限；拒绝 BUSINESS |
| 地址 | `DYNAMIC_DISABLED` | `dynamic=false`；拒绝 ALLOCATE/RENEW |
| 地址 | `POOL_STATIC_OVERLAP` | 静态地址在动态池；配置拒绝 |
| 地址 | `POOL_OVERLAP` | 两池重叠；双方 fail closed |
| 地址 | `PERMIT_WRONG_ANCHOR` | 非 anchor/旧 anchor；拒绝 |
| 地址 | `PERMIT_REVOKED` | 旧 permit 已撤销；拒绝 |
| 地址 | `ADDRESS_HELD` | 地址已被另一实例持有；拒绝 |
| 地址 | `STATIC_ANCHOR_UNREACHABLE` | 无法 fencing；不假装可用 |
| 地址 | `STATIC_FENCED_UNVERIFIED` | 新分区无法验证旧许可终止；不得签发 permit |
| 地址 | `PERMIT_SUPERSEDE_UNFENCED` | 旧 permit 未终止/fence 未完成；不得超发 |
| 地址 | `LEASE_BOUND_TO_OTHER_SESSION` | lease 不属于该 session；拒绝 |
| 地址 | `LEASE_ATTACH_STALE` | lease 绑定旧 attach；拒绝 |
| 地址 | `LEASE_OUT_OF_POOL` | 地址不属于池；拒绝 |
| 地址 | `ALLOCATOR_EPOCH_STALE` | 旧 allocator；拒绝 |
| 地址 | `POOL_LEDGER_UNAVAILABLE` | 账本缺失/损坏；fail closed |
| 地址 | `ADDRESS_QUARANTINED` | 隔离期未过；拒绝复用 |
| 路由 | `LOCAL_INTENT_DENIED` | 本机不接受；不安装 |
| 路由 | `GRANT_MISSING` / `GRANT_EXPIRED` | 无有效 grant；不安装 |
| 路由 | `OWNERSHIP_MISMATCH` | owner/epoch 不符；拒绝 |
| 路由 | `OWNERSHIP_CONFLICT` | 多 owner；双方拒绝 |
| 路由 | `ROUTE_PRECHECK_DENIED` | 默认/管理/冲突；拒绝 |
| 路由 | `ROUTE_RESIDUAL` | OS 清理未完成；数据面仍拒绝 |
| 撤销 | `REVOKER_NOT_AUTHORIZED` | 非授权 Core；拒绝 |
| 撤销 | `REVOKER_SCOPE_VIOLATION` | 非 ALL_EDGES；拒绝 |
| 撤销 | `REVOKER_EPOCH_STALE` | 授权 epoch 旧；拒绝 |
| 撤销 | `REVOKER_GENERATION_STALE` | key generation 旧；拒绝 |
| 撤销 | `REVOKER_NOT_VALID_AT_ISSUE` | 事件签发时间不在其声称授权窗口内；拒绝 |
| 撤销 | `REVOCATION_EQUIVOCATION` | 同 namespace/seq 不同 TBS；冻结 |
| 撤销 | `REVOCATION_LEDGER_CORRUPT` | 账本/ checkpoint 无效；冻结 |
| 撤销 | `REVOCATION_COMMIT_INCOMPLETE` | 事件+fence commit 半写/未 fsync；不得视为已见；fail closed |
| 撤销 | `RECONCILING` | 未 READY；拒绝新 Attachment |
| 撤销 | `REAUTH_UNREFERENCED_REVOCATION` | reauth 引用不完整；冻结/拒绝 |
| 撤销 | `REAUTH_IDENTITY_REVOKED` | 身份已吊销；拒绝 |
| 邀请 | `INVITE_EXPIRED` / `INVITE_EXHAUSTED` | 拒绝 |
| 邀请 | `INVITE_BOUND_TO_DIFFERENT_REQUEST` | 公钥/请求不同；拒绝 |
| 邀请 | `INVITE_RECOVERY_EXPIRED` | 恢复窗口过；结果不可取 |
| 邀请 | `ENROLL_REQUIRES_NAMED` | 匿名/无受限具名身份；拒绝 |
| 邀请 | `ENROLL_ONLY_VIOLATION` | ENROLL 会话请求普通客户端权限；拒绝并关闭 |
| 邀请 | `ENROLL_POP_FAILED` | CSR/PoP 失败；拒绝 |
| 邀请 | `ENROLL_AUTHORITY_UNAVAILABLE` | 只能转发/失败；不本地核销 |
| 邀请 | `ENROLL_STORE_FULL` / `ENROLL_IO` | 不报告成功；poisoned |
| 传输 | `TRANSPORT_IDENTITY_MISMATCH` | 服务器身份错；拒绝 |
| 传输 | `ROOT_PIN_MISMATCH` | 根 pin 错；拒绝 |
| 传输 | `WSS_DOWNGRADE_FORBIDDEN` | 不静默降级；拒绝 |
| 传输 | `INNER_CHANNEL_BINDING_UNAVAILABLE` | 无已评审跨端绑定；场景不开放 |

---

## 13. 验收矩阵

### 13.1 正向（P）

| 编号 | 场景 | 判定 |
|---|---|---|
| P-01 | 设备静态：认证 → Attachment → anchor permit → 地址/路由 → 双向流量 | 全链路成功；permit 绑定 session/attach/access |
| P-02 | 设备动态：认证 → Attachment → ALLOCATE/ACK → ACTIVE → 续租 → 业务 | 地址仅在 ACK 后可用；续租幂等 |
| P-03 | 组动态：两个实例同组凭据并发 | 不同 session/地址/E2E；互不影响 |
| P-04 | 组静态：单实例 | 一个 permit；`max_static_instances=1` 生效 |
| P-05 | 长期离线 30 天后静态重连 | 身份/access 未撤销则重连，沿用固定地址；新 session/nonce |
| P-06 | 长期离线后动态重连 | 幂等续租/恢复或新地址；不重装 |
| P-07 | Core A 撤销 home Core B 的 Edge | A 本地立即 fence；B 收到后 ACK；UI 逐 Core |
| P-08 | 两个 Core 同时撤销同一 Edge | 合并拒绝集合；顺序无关；幂等 |
| P-09 | 撤销后显式 reauth 引用事件 | 新 access epoch 生效；旧 epoch 不复活 |
| P-10 | 邀请一次成功一次 | 一个身份；重试同结果；次数不超 |
| P-11 | 在 ENROLL bootstrap 门禁通过后，Direct 与 WSS 各跑完整矩阵（含 ENROLL） | 仅 endpoint 不同；认证/地址/路由/撤销一致；未通过门禁前只跑不含 ENROLL 的矩阵 |
| P-12 | 路由安装冲突回滚 | 失败后精确回滚本事务；系统路由不动 |
| P-13 | Core 重启账本对账 | 先 READY 再 Attachment；缺口补齐 |
| P-14 | 动态池分区 | 各自池内分配；无地址双占 |
| P-15 | 静态 anchor 故障转移 | 新 Core 不冒用旧 permit；地址不可用或显式动态 |
| P-16 | ENROLL 受限会话：可信 Core 验证 → 交付签名凭据 → 关闭 → 新连接 AUTH/ATTACH | 旧 ENROLL 会话不得直接开业务；新连接用新身份成功；受限会话无普通权限 |
| P-17 | Core A 通过 Core–Core 认证会话向 Core B 发送 REVOKE | 不走 Edge ATTACH；B 验签、持久、fence、ACK；Edge 无法触发该流 |
| P-18 | v4 ATTACH 只承载 `AttachmentGrant`，v3 `AttachmentLease` 被拒绝 | 对象域/类型正确；无双轨；`session_id` 来自已评审内层通道 |
| P-19 | 撤销 commit 后崩溃（未取消）/半写（未 fsync）/ACK 丢失 | 重启重放并重建 fence；半写不得视为已见；ACK 重传复用精确字节 |
| P-20 | 静态 permit 撤销：账本先写 REVOKED，再通知，旧状态终止后发新 permit | 旧状态未终止不超发；新分区读不到旧账本则 `STATIC_FENCED_UNVERIFIED` |

### 13.2 负例（N）

除 §4.4、§5.7、§6.7、§7.5、§8.10、§9.7 已列出的负例外，Phase A 还必须覆盖：

| 编号 | 负例 | 判定 |
|---|---|---|
| N-X-01 | 关闭动态后静态连接仍成功、动态 ALLOCATE/RENEW 全拒绝 | 静态不受影响；动态 `DYNAMIC_DISABLED` |
| N-X-02 | 过期 Access 但未过期 Identity 发起 Attachment | 拒绝；不得用身份有效期续命 |
| N-X-03 | 旧 Attachment 重放新 TCP | 拒绝；新 nonce/session 必需 |
| N-X-04 | 旧地址 lease 被新 session 声明 | 拒绝；quarantine/epoch |
| N-X-05 | 撤销后旧路由仍在 OS，业务包仍被转发 | 验收失败；数据面必须先拒绝 |
| N-X-06 | 撤销后旧发送队列继续发包 | 验收失败；dequeue 必须 fence |
| N-X-07 | 撤销 ACK 先于持久/fence | 验收失败；ACK 顺序不可反 |
| N-X-08 | 未对账 Core 接受新 Attachment | 验收失败；启动状态机必须拒绝 |
| N-X-09 | 分区两 Core 双占同一静态地址 | 验收失败；anchor 单点规则必须拒绝 |
| N-X-10 | 分区两 Core 双占同一动态地址 | 验收失败；池重叠必须拒绝 |
| N-X-11 | 邀请 secret 出现在日志/URL path | 验收失败；redaction/片段规则 |
| N-X-12 | 邀请响应丢失产生第二个身份 | 验收失败；同公钥同结果 |
| N-X-13 | 组凭据复制后管理界面声称单设备归因 | 验收失败；必须明确组限制 |
| N-X-14 | 手工配置/邀请生成不同内部模型 | 验收失败；必须同构 |
| N-X-15 | WSS 失败静默 Direct | 验收失败；必须显式 |
| N-X-16 | 路由退出清理删除非本程序对象 | 验收失败；cookie 所有权 |
| N-X-17 | 默认路由/管理网段被自动安装 | 验收失败；预检拒绝 |
| N-X-18 | 配置哈希包含撤销账本/邀请 secret | 验收失败；摘要边界 |
| N-X-19 | Core 单文件与目录分片行为不同 | 验收失败；规范文档/哈希必须一致 |
| N-X-20 | 旧 v1/v3 对象被当作 v4（RouteGrant/Revocation/Attachment） | 验收失败；域/类型/版本必须拒绝 |
| N-X-21 | Core 用 Edge ATTACH 获取 Attachment/Address/Route | 拒绝；Core–Core 不走 Edge ATTACH |
| N-X-22 | Edge 会话打开 REVOKE 或冒充 Core–Core | 拒绝；REVOKE 仅 Core–Core 认证会话 |
| N-X-23 | ENROLL_ONLY 请求 CONTROL 写/ATTACH/ADDRESS/BUSINESS/REVOKE | 拒绝；受限会话无普通权限 |
| N-X-24 | WSS 外层证书链通过，但内层 Core 签名身份/pin 不匹配 | 拒绝；外层证书不替代 Core 身份 |
| N-X-25 | BWG3 收到未知 SPKI 后自行发现/信任并继续 | 拒绝；现有解析只接受预置 SPKI，不得 TOFU |
| N-X-26 | Direct ENROLL 失败后改用明文“先连上再认证” | 拒绝；无明文回退 |
| N-X-27 | v4 ATTACH 流出现旧 `AttachmentLease` 或 lease/grant 双轨 | 验收失败；v4 只允许 `AttachmentGrant`，v3 lease 不得出现 |
| N-X-28 | Core–Core 未持有单独有效 Core 业务中继权限却开 BUSINESS | 拒绝；Core–Core 不得借 BUSINESS 绕过；无权限只允许 REVOKE/控制等授权流 |
| N-X-29 | 有单独 Core 业务中继权限但把它当 Edge Attachment/RouteGrant 使用 | 拒绝；中继权限只约束 Core→Core 业务，不产生 Edge subject/地址/E2E 身份 |

---

## 14. 与提案条款的映射

| 提案 | 本文落点 |
|---|---|
| §6 身份模型 | §3、§4、§5.6 |
| §7 统一连接资格/地址正交 | §5、§6、§10 |
| §7A 任意 Core 撤销 | §8 全部 |
| §8 地址管理 | §6 全部 |
| §9 自动路由 | §7 全部 |
| §10 一次性入网 | §9 全部 |
| §11 冷启动/离线恢复 | §5.4、§6.5、§6.6、§8.7 |
| §14 不变量 | §1.3（逐条） |
| §15 Phase A | 本文对象/事务/状态机/预算/验收 |
| §16 验收矩阵 | §13 + 各节负例 |

---

## 15. 开放问题（必须先解决再进入 Phase B 实现）

1. **Authority/IssuerScope 扩展**：`EdgeAccessRevoker`、`EdgeAccessRestorer`、`AddressAuthority`、`EnrollmentAuthority` 如何加入现有 `Authority`/`IssuerScope`/`may_issue`，同时保持旧对象不误授权。必须给出显式映射和负例，不能只加 enum 变体。
2. **新对象 wire schema 冻结**：本文给字段语义，但 CBOR key 编号、枚举值、长度上限、扩展规则仍需在 Phase A 评审中冻结并生成正/负向量；不得在实现时临时决定。
3. **组防复制**：协议无法阻止已交付的组私钥被复制；只能靠 `max_concurrent_sessions`、组吊销和审计。管理界面措辞必须与这一事实一致。
4. **跨 Core Attachment split-brain**：分区时两个 Core 可能各自看到活动 Attachment；本文保证地址安全（静态 anchor/动态分池），但不保证全局单一会话。是否需要额外全网 attachment 登记，属于后续增强，不能偷偷承诺。
5. **静态 re-anchor 可用性**：本文选择“无法证明旧 anchor 释放就 fail closed”，牺牲可用性换无双占。若产品要求更高可用性，必须另立带 quorum/租约的地址所有权协议，不能降低 fencing 规则。
6. **时钟信任**：所有时间窗依赖可信 UTC；当前没有独立可信时钟服务。实现必须定义时钟跳变、回拨、闰秒和离线漂移的失败策略。
7. **Windows 目录持久性**：现有 enrollment store 明确 `directory_entry_durability_guaranteed=false`；新版邀请/账本若要在 Windows 宣称崩溃持久，必须单独解决目录项 flush，不能沿用文件 `sync_all` 推断。
8. **旧对象迁移**：v3 `NodeIdentity`/`AttachmentLease`/`RouteGrant`/`AuthorityRevocation` 不自动变成 v4；v4 APP 只接受 `AttachmentGrant`，v3 lease 不得出现在 v4 ATTACH。Phase G 迁移工具必须只读解析、列出需重签对象，不把旧状态当新 Session/Lease/Attachment 导入。
9. **撤销账本压缩**：过期事件何时可压缩、压缩后如何证明“没有复活”、备份/恢复如何避免整账本回滚，需要单独的持久性设计；本文只要求活跃事件不驱逐、checkpoint 连续。
10. **性能测量**：毫秒级撤销、传播延迟、队列零窗口、路由回滚时间必须在 Phase C 用真实机器测量并报告分布；本文的所有数字只是预算，不是已实现指标。
11. **ENROLL bootstrap 安全设计（阻塞）**：当前 BWG3 的 `SpkiResolver` 只接受预先已知的 SPKI，不能直接支持“只有 NetworkRoot pin 的新客户端”。必须独立设计并评审：Core 签名身份的首次验证、客户端 PoP、抗重放、前向保密、WSS/Direct 一致性、无明文/无 TOFU 回退。未完成前 ENROLL 运行时路径保持关闭。
12. **ENROLL/Auth 模式与会话契约的裁定**：会话契约的 `HELLO.mode` 目前只有 device/group/anonymous，`ENROLL` 标为“仅具名”。新版需要明确 ENROLL_ONLY 的受限具名身份/握手属于独立 prelude 还是会话模式；不得靠匿名升级或普通 AUTH 冒充。该裁定必须与 `docs/protocol/boreas-next-session.md` 同步，不能两套并存。
13. **Core–Core 承载**：Core–Core 认证/邻接已有独立机制；本契约规定 REVOKE 不走 Edge ATTACH。若 Phase C 决定把 REVOKE 承载在统一多路复用上，必须与会话契约共同冻结 Core–Core 认证状态和流许可，不得复用 Edge 的 `AUTH`/`ATTACH` 语义。Core–Core BUSINESS 必须另有有效中继权限，不能借用 Edge Attachment。
14. **v4 AttachmentGrant 冻结**：裁定已定：v4 APP 只用新域 `AttachmentGrant`，v3 `AttachmentLease` 只复用双签/持久事务原语；会话文档 §3.6 必须同步，不得在 v4 承载旧对象。
15. **内层通道 session_id 绑定评审（阻塞）**：`session_id` 必须来自已评审内层通道的跨端 transcript/exporter，并绑定 net/subject/generation/epoch/target/nonce；`transport_id` 只单独存储/校验关联，不参与派生。不得用各自本地 secret + nonce 或 `transport_id` 代替。没有已评审绑定则不开放该场景。
16. **撤销日志原子性实现**：事件 + fence delta 必须同一 append commit；启动完整重放并重建 fence；半写/未 fsync 不得标记已见；崩溃点必须覆盖“commit 后未执行”“半写”“ACK 丢失重传”并 fail closed。

---

## 16. 明确不声称的事项

- 本文**没有**实现任何对象、状态机、撤销通道、地址分配器、路由管理器或邀请服务。
- 本文**没有**改变 `8bde51f5` 的代码、运行时行为、Git 历史或现有协议。
- 本文**没有**证明现有测试通过；禁止以本文代替编译、测试、clippy 或真实机器验收。
- 本文**没有**设计隐蔽扫描规避、未授权访问或漏洞利用。
- 本文**没有**宣称“全网即时生效”；只定义 ACK/未确认的呈现和 fail-closed 规则。
- 本文**没有**把现有 `StatusSnapshot` 周期、`AuthorityRevocation` 邮箱、`revoke_cleanup` 表或 TUN 适配器等同于新语义。
- 本文**没有**声称现有 BWG3 已支持匿名/未知新凭据，也没有声称 ENROLL 首连、受限 PUBLIC 或“仅预置 NetworkRoot”的运行时路径已经可用。ENROLL bootstrap 是阻塞设计项；在完成前，不得以明文、TOFU、未知 SPKI 或 WSS 站点证书替代 Core 身份。
- 本文**没有**把 Core–Core 会话等同于 Edge ATTACH；`REVOKE` 只在 Core–Core 认证会话上承载，Edge 不得冒充 Core。
- 本文**没有**在 v4 APP 保留 v3 `AttachmentLease`；v4 只用 `AttachmentGrant`，v3 lease 只提供可适配的双签/持久事务原语。
- 本文**没有**把 `transport_id`、本地 secret+nonce 或“最近见过 peer”当作 session 绑定/完整性证明；没有已评审内层通道绑定就不开放场景，不能严格对账就拒绝新 Attachment。
- 本文**没有**把撤销事件与 fence 拆成两个可独立成功的写，也没有把手工邻居配置、年龄或“最近见过”当作网络成员/完整性证明；成员来自已认证签名目录/策略，提交源是单一 `RevocationLog` commit。

---

*End of Phase A lifecycle contract (design only).*
