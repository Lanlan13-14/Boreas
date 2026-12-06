# Boreas Next 架构改进方案

> 状态：架构提案 v2，已进入分阶段实施；本文描述的是目标而非已发布能力。阶段与验证证据见 [实施记录](docs/engineering/boreas-next-implementation.zh-CN.md)。
>
> 基线：`main` / pre17 对应提交 `8bde51f5e4d0e32b2eb5d3addd37f0e7088f833b`。
>
> 目标：不是给现有 v3 再叠兼容层，而是重新收敛传输、控制、身份、地址、路由、入网和生命周期。

## 0. 本版结论

下一版 Boreas 的用户模型应当是：

1. **最多两个节点监听入口**：一个 Direct TCP，一个 WSS；可以只开任意一个，也可以同时开启。
2. **全部节点间协议复用这两个入口**：Edge–Core、Core–Core、控制、入网、恢复、接入、业务握手、认证通信和数据都不得要求第三种业务监听端口。
3. **连接内统一多路复用**：控制与业务都进入有类型的逻辑流，但数据面帧不必与签名对象使用同一种载荷编码。
4. **v4 是破坏性升级**：不混跑新旧节点，不读取或转换旧配置，不导入旧状态，不提供迁移命令，不做协议降级，也不保留旧六端口旁路。
5. **长期身份与单次会话解耦**：节点长时间离线后，配置未改变即可重新认证、接入并建立全新会话，不要求管理员重新部署。
6. **所有客户端使用统一认证与接入路径**：Core 在同一复用连接中完成凭据验证、当前状态同步、Attachment 和权限确认，不要求连接外部认证服务。
7. **地址来源与连接资格完全正交**：静态地址和 DHCP 动态地址都能连接、长期离线后重连、使用独立设备身份或共享组凭据；静态地址不代表绕过认证，动态地址也不代表必须重新部署。
8. **支持独立设备身份与共享组凭据**：共享凭据不能共享会话或地址，不伪装成唯一设备。
9. **静态地址与动态分配可同时启用**：关闭动态分配时只使用静态地址；开启动态分配后静态节点仍不需要申请地址；没有任何静态分配时自然就是纯动态。
10. **所有模式自动配置 TUN、地址和网段路由**：路由安装自动化，路由接受和网络授权保持显式。
11. **复用 Direct/WSS 完成一次性入网**：服务端定义节点策略，Edge 安装器只接收一条有期限、有次数限制的链接。
12. **任意 Core 均可撤销任意 Edge**：NetworkRoot 授予每个 Core 全网 Edge 接入撤销权限，不受 home Core 或当前接入 Core 限制。
13. **撤销走实时事件而非周期快照**：在线 Core 收到并验证撤销后立即本地执行，目标为毫秒级；Core–Core 传播允许正常网络延迟，Edge 所连 Core 离线时该 Edge 本来就不能继续通过它在线。
14. **撤销接入与吊销长期身份分开**：前者停止当前及后续 Attachment，直到显式重新授权；后者使长期身份失效，需要重新签发或入网。二者均不会自动恢复。
15. **随机化入口路径降低扫描面，但绝不以秘密路径替代认证**。
16. **一键入网和手工配置同等重要**：链接只自动化部署，不能成为 Edge 配置复杂化的借口；手工 Edge 的目标复杂度是可略高于 WireGuard，但不应达到 OpenVPN 多配置文件/多证书细节的部署负担。
17. **Edge 就是一个配置文件加一个程序启动**：默认 `boreas <config>` 即完成加载、认证、接入、地址处理、TUN 与路由配置和运行；不要求第二份配置、外部凭据文件、材料目录、预配 TUN 或路由脚本。
18. **配置内有 endpoint、私有凭据与公共信任信息**：动态地址省略 address，静态地址只增加一行；凭据可由安装器生成后写入同一配置文件，普通用户不接触内部对象。
19. **Direct 与 WSS 对 Edge 完全同构**：使用默认传输参数时只改一行 endpoint；两者均支持认证、多路复用、静态/DHCP、一次性邀请、Core–Core、撤销与自动路由。保活间隔可按传输独立设置。
20. **Core 也只有一个逻辑配置**：默认一个自包含 `core.toml`，执行 `boreas <config>`；不要求手工拼装材料目录、多个证书文件、systemd 网络脚本和多个状态配置。
21. **目录只是同一配置的可选拆分视图**：可将 Core 配置按职责拆到一个目录的多个 TOML 中，启动时按确定规则合并为一个文档；不是多套独立配置，也不改变单文件与目录部署的语义。

本版不引入“静态地址 = 无中心静态信任”“DHCP = 另一套托管认证”这两套割裂模型。Core 是所有客户端的统一认证与接入点；静态/DHCP 只决定接入成功后地址如何取得。是否另设完全不依赖当前 Core 授权的 WireGuard 式信任模式，不属于本版范围。[INFERRED]

v4 延续 v3 建立的 Core/Edge 节点职责，而不是复用 v3 的协议和端口，也不是回到最早的固定点对点互联。Edge 主动连接 Core，由 Core 验证身份和接入许可、确认静态地址或分配动态地址；Core–Core 使用同一传输与复用层。一 Core 一 Edge 是验证接入链路的最小拓扑，不是产品的拓扑上限。

这里的“DHCP”只指 **Boreas 客户端自动申请、续租、释放、回收和可选预留地址**，与常见 DHCP 的用户语义一致；本期不承诺接受标准 DHCP Discover/Request 报文，也不接未修改的第三方 DHCP 客户端。

## 1. 为什么要重构，而不是继续补 v3

当前 v3 的 `node_v3.rs` 按 `ListenerKind` 将 Recovery、Bootstrap、Identity Prelude、Business、Control 和 Attachment 分别绑定 TCP listener。当前签名目录还把 Directory、Attachment、Business、Identity Prelude 作为不同 Service locator 发布。当前 NodeIdentity 又将 NodeID、角色、home Core、VIP 和密钥强绑定，当前 v3 要求管理员预配 TUN、地址与逐条路由。[KNOWN]

因此问题不只是 TOML 字段多，而是以下四种边界被混为一谈：[INFERRED]

- 内部服务模块边界 = 外部监听端口；
- 长期节点身份 = 永久地址 = 唯一设备；
- 连接认证 = 在线授权 = 当前业务路由；
- 操作系统网络配置 = 管理员手工步骤。

继续加配置字段或把几个 socket 指向同一端口，只会保留原有状态机并增加一个路由外壳。本版要求重构状态机与对象边界。[INFERRED]

## 2. 目标与非目标

### 2.1 必须达到

- 一台 Core 对外最多需要 Direct、WSS 两个端口。
- 任一启用的入口均提供完整的 Boreas 节点间能力，不再按服务类型缺能力。
- Edge 默认不监听入站业务端口，主动建立到 Core 的复用连接。
- Core–Core 使用同一协议栈与逻辑流模型。
- 同端口同连接的匿名、设备认证、组认证、授权和业务流有明确不同的安全阶段。
- 静态地址、动态地址、独立设备和共享组客户端均走同一认证与 Attachment 状态机。
- 长期离线后，静态客户端可重新连接并沿用固定地址；动态客户端可续租或取得新地址，无需重新部署。
- 动态分配不依赖全网每次请求共识，同时保证地址不重复。
- 共享凭据支持多个并发客户端，每个客户端拥有独立会话、地址和数据面密钥。
- 一次性邀请具有原子次数限制、期限、幂等恢复和持久化审计。
- 程序自动配置网段路由、处理变更并清理自身状态，不覆盖用户已有路由。
- Direct/WSS 切换不自动削弱网络身份、网络根或授权校验。
- 任意 Core 可对任意 Edge 发起有签名的接入撤销或长期身份吊销。
- 在线 Core 收到有效撤销后目标毫秒级停止相关接入、会话、流和地址使用，不等待周期状态发布或旧租约自然到期。
- 无链接的手工 Edge 只用一个自包含 TOML 完成配置；静态 IP 只增加一个地址字段。
- 启动命令默认只需要程序路径和该配置路径，无需额外环境变量、材料目录、外部凭据文件或路由脚本。
- 手工配置不得要求用户理解或填写 listener、Core 图、Attachment、NodeID/VIP 映射、内部材料文件名、服务端口和逐条路由。
- Core 默认只有一个自包含配置文件；可选目录拆分只是同一文档的物理分片，合并前后语义与配置哈希一致。
- Core 的 WSS 证书链、私钥、网络凭据、公共信任、地址池、路由、入网和高级限制都能在一个逻辑配置内表达，无需外部脚本拼接。

### 2.2 本期不做

- 不在同一 TCP 端口同时嗅探 Direct 和 TLS/WSS；两个传输端口可同时开，单端口只承担一种传输。
- 不支持旧节点在线互通、旧配置转换或旧状态导入。
- 不把共享证书宣称为可精确识别单设备。
- 不将网络地址或随机 URL 当成秘密凭证。
- 不允许邀请链接下发任意脚本或自动信任任意二进制。
- 不在第一版提供任意源端默认路由、全网段导出和透明二层桥接；这些必须另行定义授权与冲突处理。
- 不将设计文档、单元测试或编译成功当成完整多节点验收。
- 不把一键链接作为唯一可用部署方式，也不把网络内部复杂性转嫁给手工配置者。
- 不要求普通 Edge 操作者逐文件拼装 PKI 对象；必要的私有凭据与公共信任信息都归一到同一个配置文件的独立区块。
- 不要求普通 Edge 操作者把 Core 证书、节点身份、路由授权、状态文件和地址策略拆成多份配置逐项理解。
- 不允许目录分片产生重复覆盖、顺序猜测或隐式 include；同一逻辑配置只能有一个确定解释。

## 3. 总体架构

```text
                     ┌──────────── Core ────────────┐
 Edge / Core ───────▶│ Direct Listener（可选）      │
                     │ WSS Listener（可选）         │
                     └──────────────┬───────────────┘
                                    ▼
                         Transport Session Establishment
                                    ▼
                          Stream Multiplexer / Scheduler
                                    ▼
                 ┌──────────────────┼───────────────────┐
                 ▼                  ▼                   ▼
        Public / Enrollment    Authenticated Control   Business / E2E
                 │                  │                   │
       ┌─────────┼────────┐         │                   │
       ▼         ▼        ▼         ▼                   ▼
   Bootstrap  Recovery  Invite   Directory           Data Streams
   Session    Session   Enroll   Attachment          Open / Relay
   Publish    Publish   Status   Address Lease       Receive Lane
                              Capability             Confirmation
                              Sync                   Close / Reopen

                 Authenticated Core–Core Control
                 ┌──────────────────────────────┐
                 │ REVOKE / DENY 优先事件流      │
                 │ ACK / epoch / 冲突检测        │
                 │ 在线 Core 立即执行本地撤销    │
                 └──────────────────────────────┘
```

核心规则：**端口只描述传输，Stream 描述操作，Credential 描述身份，Grant 描述权限，AddressLease 描述地址所有权。**五者不能互相替代。[INFERRED]

### 3.1 保持现有的数据面职责分离

控制流、E2E 握手与数据包流可以共享物理连接和调度器，但不因此共享以下对象：[INFERRED]

- 根私钥、设备私钥、组凭据与会话密钥；
- 长期身份、当前授权、静态地址分配、动态地址租约与路由许可；
- 控制消息大小限制、业务带宽预算和匿名资源预算；
- 控制面失败与已经建立的数据流生命周期。

### 3.2 逻辑模块

| 模块 | 职责 | 不负责 |
|---|---|---|
| Transport | Direct、TLS、WebSocket、底层 TCP | 不授予节点权限 |
| Session | 网络、协议版本、目标 Core、会话建立和取消 | 不分配地址 |
| Multiplexer | 逻辑流、优先级、背压、配额、关闭 | 不解释业务授权 |
| Public Control | 公共签名对象和受限 Bootstrap | 不枚举私有目录 |
| Enrollment | 邀请、PoP、签发、幂等交付 | 不创建业务路由 |
| Identity | 设备/组身份、会话身份、权限主体 | 不直接证明 IP 所有权 |
| Directory | 签名拓扑、endpoint、状态同步 | 不自动信任 TOML，不延迟实时撤销 |
| Revocation | Core–Core 撤销传播、ACK、冲突与本地即时执行 | 不修改长期身份，除非操作明确为身份吊销 |
| Attachment | 所有客户端的当前接入、续期与 Core 绑定 | 不根据地址来源改变认证规则 |
| Address Manager | 静态注册、动态分配、续租、回收 | 不负责系统路由 |
| Route Manager | 路由意图、授权交集、系统路由生命周期 | 不扩大数据面权限 |
| Business | 业务流、逐包 ACL、E2E | 不管理长期邀请 |

## 4. 两个端口与统一复用协议

### 4.1 监听模型

一个 Core 的默认配置语义为：

```toml
[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.com"
```

`kind` 字段取消。listener 不再有 bootstrap、business、recovery 等模式。[INFERRED]

支持：

- 仅 Direct；
- 仅 WSS；
- Direct + WSS。

一个 Core 可以出于未来负载或域名的特殊需求监听多个 socket，但普通配置不允许由此重新产生按协议拆端口的模型。公开发布的是逻辑 endpoint 集合，不是六种服务端口。[INFERRED]

### 4.2 外层建立顺序

```text
Direct:
TCP connect
→ 端到端验证 Boreas 目标 Core 并建立加密内层通道（无外层 TLS）
→ TransportHello
→ 节点/组认证，或仅准许 PUBLIC / ENROLL 的受限会话声明
→ Multiplexer Start

WSS:
TCP connect
→ TLS（验证 SNI、证书链、外部证书身份）
→ HTTP WebSocket Upgrade
→ 使用与 Direct 相同的 Boreas 加密内层通道和 Core 验证
→ TransportHello
→ 节点/组认证，或仅准许 PUBLIC / ENROLL 的受限会话声明
→ Multiplexer Start
```

WSS 的 HTTP 请求与 TLS 证书只解决外层传输和站点身份；Boreas 身份、NetworkRoot、当前接入授权和业务权限仍独立验证，与客户端使用静态地址还是 DHCP 无关。[INFERRED]

本机可分别设置顶层 `wss-ping-interval-seconds` 与 `direct-ping-interval-seconds`，均为整数 `1..=86400`，缺省 `120`。WSS 使用 WebSocket 控制帧；Direct 使用已认证加密通道内的 Boreas `PING`/`PONG`，不是 TCP keepalive。Core 仅向其他 Core 主动发 Ping，Edge 只向当前 Core 主动发 Ping，Core 对 Edge 仅应答。两端不交换间隔。Ping 写出并刷新后最多等 30 秒匹配 Pong，不能以没收到对端主动 Ping 认定掉线。保活不修改会话授权和地址租约期限。

入网前客户端尚无长期凭据，但仍须先验证目标 Core，且只能使用受限入网能力。凭据签发交付后，用新会话做完整认证；已建立的匿名公共会话和入网会话都不能原地升级。基线 BWG3 要求双方事先能按 SPKI 哈希解析彼此公钥，不提供这两种受限会话；新版须单独设计并验证此边界，不回退到明文或未验证的对端。[KNOWN/INFERRED]

### 4.3 TransportHello 的最小语义

不在这里锁定字节布局，但字段语义必须包括：

- 协议版本与能力位；
- NetworkID；
- 连接模式：独立设备、共享组、匿名公共操作；地址来源不在这里作为认证模式；
- 目标 Core 的身份引用；
- 客户端随机数、服务端随机数和会话 ID；
- 支持的复用与算法参数；
- 认证方式引用，不直接携带根私钥或邀请明文。

匿名公共操作不能因此进入私有控制或业务流。[INFERRED]

### 4.4 全部多路复用的 Stream 类型

| Stream class | 示例 | 默认生命周期 |
|---|---|---|
| PUBLIC | Bootstrap、Recovery、公共目录子集 | 短流，有独立配额 |
| ENROLL | 邀请声明、CSR/PoP、结果交付 | 短流，可幂等重试 |
| CONTROL | Directory、Membership、Status、拓扑同步 | 长流或有界请求流 |
| ATTACH | 所有客户端的接入、续租、迁移和撤销通知 | 长流或短事务流 |
| ADDRESS | 动态地址申请、续租、释放、迁移 | 短事务流 |
| BUSINESS | E2E 业务建立、接收通道、数据帧 | 长流，严格背压 |
| EVENT | 本地状态、明确错误、取消、保活 | 有界，不泄露私有信息 |
| REVOKE | Core–Core 接入撤销、身份吊销、ACK 与冲突处理 | 最高优先级、有界事件、禁止被业务流排队阻塞 |

同一物理连接里，多个流不得通过共用一个全局锁串行执行签名、磁盘 fsync 或大块数据拷贝。[INFERRED]

### 4.5 流帧与背压

协议必须定义：[INFERRED]

- 全局帧长度上限、单流初始窗口、连接级窗口；
- 每类流的并发数、排队字节、创建速率和处理超时；
- 控制、地址、入网事件的最低保留配额，不能被业务流饿死；
- 匿名流独立上限，不能消耗全部认证连接资源；
- 数据流逐流背压，不能因一个目的地阻塞全部控制和其他目的地；
- RST_STREAM、GOAWAY、半关闭、取消传播和幂等重开；
- 慢客户端、大量零窗口流、重复 FIN/RST、未知 stream type 的拒绝路径；
- 空闲保活与真实业务活跃分开统计，keepalive 不延长授权或地址租约。

不得只实现“每条消息带 stream ID”就宣称完成多路复用。必须实测混合负载下的控制延迟、单流阻塞和连接级内存上限。[INFERRED]

### 4.6 每条消息的绑定

每条 StreamOpen 或首条业务请求应可绑定：[INFERRED]

- NetworkID；
- SessionID 和目标 Core；
- CredentialID / DeviceID / GroupID；
- 当前授权 epoch；
- 所需能力；
- 静态地址分配或动态地址租约引用（如适用）；
- 请求 ID 和幂等键（事务类操作）。

服务端不得因为请求来自同一个认证连接就跳过对具体操作和对象的权限检查；但也不得无意义地在每个数据帧重新做完整 PKI 验证，应在会话建立后使用明确的 epoch guard。[INFERRED]

## 5. 路径、扫描面与 WSS 伪装

### 5.1 正常长期 WSS 路径

每个网络/节点入口可配置随机、高熵、不可预测路径。路径可在邀请和受保护目录中分发，不需要固定为 `/boreas`。[INFERRED]

路径策略可包括：

- 部署时随机生成；
- 轮换；
- 多域名/多路径映射到同一逻辑 endpoint；
- 在签名目录中发布当前可用路径。

但公开 DNS、CDN 日志、浏览器历史和代理日志都可能记录路径，所以它最多是低强度扫描缓解，不是身份认证。[INFERRED]

### 5.2 Direct/WSS 一次性入网

两种入口都支持同一邀请协议：

```text
boreas-enroll://...#<高熵邀请秘密>
```

邀请外层记录 Direct 或 WSS endpoint；邀请秘密使用 URL fragment，避免进入 WSS 的 HTTP 请求路径、CDN access log 和 Referer。安装器根据 endpoint 建立 Direct 或 WSS Session，再打开相同 ENROLL 流。[INFERRED]

WSS 可使用正常随机路径，但邀请秘密不放入该路径，也绝不把长期 WSS 路径本身当成长期密码。Direct 没有 URL 路径概念，也不需要为此模拟 WSS 路径。[INFERRED]

### 5.3 扫描响应

- 未通过 TLS/HTTP/WebSocket 入口条件的普通请求返回统一静态页或统一关闭行为。
- 未知路径、错误路径和已知路径未认证响应尽量保持相同状态、长度区间和时间策略，避免形成明显 oracle。
- 不用无限延迟拖住扫描器；所有请求仍有硬超时与全局资源上限。
- 静态页可被 CDN 缓存，但不能缓存邀请结果、节点身份或私有目录。
- 日志不能记录邀请秘密、完整 URL fragment、设备私钥或会话秘密。
- 错误信息对外统一，详细原因仅写入有访问控制的本地审计。

安全性来自外层 TLS、网络根 pin、PoP、设备/组认证和具体流授权，不来自“扫描器猜不到路径”。[INFERRED]

## 6. 身份模型：设备、共享组与临时会话分离

### 6.1 三种主体

| 主体 | 能证明什么 | 不能证明什么 |
|---|---|---|
| DeviceIdentity | 某个长期设备持有私钥并被授权 | 当前某条流必然有业务权限 |
| GroupCredential | 持份者属于某共享接入组 | 具体是哪台设备、单设备不可抵赖 |
| SessionIdentity | 当前连接和流的临时密钥绑定 | 长期组成员资格或永久地址 |

### 6.2 独立设备身份

管理员可以预先配置设备身份，也可以通过一次性邀请让 Core 的受限签发服务签发。设备身份只证明长期主体，不编码连接使用静态地址还是 DHCP。[INFERRED]

要求：

- 设备私钥本地生成并持久保存；
- 身份、网络策略、地址分配和 ACL 分别签发与验证；
- 长期离线后，身份和配置未改变即可重新连接，不要求重新生成设备材料；
- 每次连接均向当前 Core 完成认证、状态同步和 Attachment；
- 旧 TCP、旧 SessionID、旧 Attachment 和旧 E2E 密钥不复活；
- 静态客户端认证后使用预配置地址，动态客户端认证后申请或续租地址；
- 地址来源不影响凭据验证、角色、ACL、E2E 或业务授权。

### 6.3 统一当前接入

独立设备与共享组都通过 Core 的统一 Attachment 建立当前接入关系：[INFERRED]

- 需要时先通过同一连接的 PUBLIC 流刷新 Roots/Policy/Status；
- 新 Attachment 指定当前接纳 Core、主体和授权 epoch；
- 新会话绑定身份、Attachment epoch 与当前状态；
- 身份未被吊销、接入未被撤销时，长期离线不导致配置失效；
- 撤销接入后不会自动恢复，必须由管理员显式重新授权；长期身份吊销后必须重新签发或入网；
- 未被拒绝的连接可以自动恢复，过期旧授权本身不能继续使用；
- 静态地址与 DHCP 只发生在接入后的地址处理阶段，不能成为绕过 Attachment 的入口。

### 6.4 共享组模式

GroupCredential 可以安装到多个客户端，但每次连接必须：

1. 生成独立 SessionID 和临时密钥；
2. 完成组凭据认证和 PoP；
3. 获取独立的在线 SessionGrant；
4. 获取独立动态地址或明确允许的实例地址；
5. 建立独立 E2E 与逐流授权。

服务端按 `(GroupID, SessionID)` 建立会话，不得把所有共享组客户端折叠成同一个 Peer。[INFERRED]

共享组限制：

- 吊销组凭据会影响所有持份者；
- 审计最多归因到组，除非另有每设备因素；
- 共享凭据加同一静态 IP 不允许多个并发实例；
- 若需要静态共享配置同时支持并发，必须由本地生成唯一实例密钥/实例 ID，并配合动态地址或服务端实例注册；只有完全相同的静态密钥和静态 IP 时，不可能可靠区分设备。[INFERRED]

## 7. 统一连接资格，地址来源正交

本版采用一个认证与接入模型。Core 在同一个 Direct/WSS Session 内完成当前状态同步、身份/组认证、Attachment 和权限确认；客户端不需要连接外部 Status 或 Attachment 服务。[INFERRED]

| 项目 | 独立设备 + 静态地址 | 独立设备 + DHCP | 共享组 + 静态地址 | 共享组 + DHCP |
|---|---|---|---|---|
| 凭据认证 | 独立设备身份 | 独立设备身份 | 共享组凭据 | 共享组凭据 |
| 当前 Attachment | 必需 | 必需 | 必需 | 必需 |
| 地址取得 | 校验固定分配 | 申请或续租 | 校验实例固定分配 | 每会话申请或续租 |
| 长期离线后 | 重连并沿用固定地址 | 重连、续租或换地址 | 重连并校验地址所有权 | 重连、续租或换地址 |
| 是否需要重新部署 | 否 | 否 | 否 | 否 |
| 自动网段路由 | 是 | 是 | 是 | 是 |
| E2E 与业务 ACL | 相同安全要求 | 相同安全要求 | 相同安全要求 | 相同安全要求 |

静态地址只省略地址申请事务，不会跳过身份认证、当前接入、权限验证或新 Session 握手。DHCP 只增加地址申请/续租事务，不会改变长期凭据、连接资格或重连规则。[INFERRED]

共享组使用静态地址时，每个并发实例仍须有不同的地址所有权。完全相同的共享凭据和同一个静态 IP 不允许并发占用；需要多实例时使用不同实例地址或 DHCP。[INFERRED]

本版不引入“静态地址即可绕开 Core 当前授权”的独立静态信任模式。是否另设完全不依赖当前 Core 授权的 WireGuard 式模式，必须作为未来独立安全选项定义，不能与静态 IP 混为一谈。[INFERRED]

## 7A. 任意 Core 撤销任意 Edge

### 7A.1 权限模型

NetworkRoot 向每个 Core 授予独立的 `EdgeAccessRevoker` 权限，作用域是整个 NetworkID 下的全部 Edge，不受 home Core、当前 Attachment Core、静态/DHCP、独立设备/共享组限制。[INFERRED]

撤销对象包含：

- NetworkID；
- 目标 DeviceID/GroupID 或明确的 SessionID；
- 被撤销主体的长期身份 generation；
- 操作类型：接入撤销或长期身份吊销；
- 发起 Core、签发者身份与授权 epoch；
- 每个发起 Core 独立维护的持久单调撤销序号；
- 被撤销主体当前的 access epoch；
- issued-at、原因代码和全局唯一事件 ID；
- 签名与规范编码原文。

任何 Edge 都可被任意在线 Core 撤销。不能只有 Edge 的 home Core 或当前接纳 Core 才能操作。[INFERRED]

### 7A.2 两种明确的管理操作

| 操作 | 立即效果 | 后续效果 | 恢复方式 |
|---|---|---|---|
| RevokeAccess | 撤销当前及未来 Attachment，停止新流并终止既有业务流 | 长期设备身份仍保留，但不得自动重新接入 | 管理员显式创建新的接入授权 |
| RevokeIdentity | 吊销长期身份及其全部接入、会话和业务 | 身份不再可用 | 重新签发或重新入网 |

撤销接入不是“等待租约到期后自动恢复”，长期身份吊销也不是同一操作的别名。管理接口必须明确区分，防止误操作。[INFERRED]

共享组可选择撤销某个 SessionID 的接入，或撤销整个 GroupCredential；共享凭据本身不能提供单设备密码学归因。[INFERRED]

### 7A.3 在线传播与执行

```text
管理员在任意 Core 发起撤销
→ 本地验证管理权限、目标、access epoch 和发起方单调序号
→ 持久化撤销事件
→ 本地立即执行
→ 通过 Core–Core REVOKE 优先流传播给其他在线 Core
→ 每个接收 Core 独立验签和防重放
→ 接收 Core 本地立即执行并返回 ACK
```

时效语义：[INFERRED]

- 本地签名验证、持久提交、会话取消、流关闭、地址所有权停用目标为毫秒级；应通过真实机器测量，不能预先宣称固定 SLA。
- Core–Core 之间允许正常网络传播延迟，端到端撤销时间包含该延迟。
- 只要 Core 在线且收到撤销，就必须立即执行，不等待下一轮周期快照、Status TTL、Attachment TTL 或地址租约到期。
- Edge 所连 Core 离线时，Edge 无法继续经该 Core 在线通信；该 Core 恢复后先同步撤销账本，再恢复任何 Edge 接入。
- Core 暂未收到事件属于传播尚未完成，不能伪称全网已生效；管理接口必须显示每个 Core 的已确认/未确认状态。

当前 pre17 的在线发布周期是 20 秒、TTL 60 秒，且现有撤销代码并非任意 Core 全网撤销任意 Edge 的完整产品语义。[KNOWN] 新版必须增加即时撤销事件通道，不能依赖这个周期满足毫秒级目标。[INFERRED]

### 7A.4 本地原子执行

接收 Core 应在同一个撤销事务中：[INFERRED]

1. 将目标授权 epoch 标为已撤销；
2. 阻止新 Attachment、新业务流、地址续租和路由许可；
3. 取消目标 Session 及其接收通道；
4. 关闭所有相关控制/业务流并释放 E2E 会话；
5. 撤销静态地址的当前使用许可，或终止动态地址租约；
6. 删除本机拥有的相关转发状态，按路由所有权清理本机路由；
7. 停止已排队但尚未发送的目标数据；
8. 记录撤销 ID、接收时间、执行时间、断开流数和 ACK。

静态地址保留不因此删除；撤销的是它的当前接入使用权。动态租约是否进入隔离期由地址管理器处理，不能立即复用给别的会话。[INFERRED]

### 7A.5 并发、乱序与重启

- 撤销按 `(NetworkID, issuer-core, issuer-authorization-epoch, issuer-sequence)` 判重和防重放；不同 Core 使用各自序号空间，不需要全局共同序号。
- 多个 Core 可撤销同一 Edge；重复执行相同事件必须幂等，不同 Core 的撤销合并为可交换的拒绝集合，不因到达顺序不同而恢复访问。
- 同一发起方的同序号不同内容必须报冲突；跨 Core 的同序号只是不同命名空间，不得误判冲突。
- RevokeAccess 绑定被撤销的 access epoch；显式重新授权必须创建引用该撤销事件的新、更高 access epoch。旧 Attachment 或旧 access epoch 永远不能复活。
- 不同 Core 并发发起撤销和重新授权时，以签名对象中的主体、上一代授权哈希和单调 epoch 构成确定顺序；撤销同一 epoch 永远胜过该 epoch 的授权。
- 身份吊销优先于接入重授权，不能用新 Attachment 绕过长期身份吊销。
- Core 重启后先加载持久撤销账本并向其他在线 Core 同步缺口，未完成对账不得接受新 Attachment。
- 控制 ACK 只证明接收 Core 已验证并本地执行，不伪造其他 Core 的全网确认。
- 业务大流量、流零窗口或大量数据帧不能阻塞 REVOKE 流和本地取消事件。

## 8. 地址管理：静态、动态与混合

### 8.1 地址对象分离

```text
DeviceIdentity       长期主体
SessionIdentity      当前连接
StaticAssignment     签名固定地址
DynamicLease         当前动态地址所有权
Attachment           所有客户端的当前接入关系
RouteGrant           可用源/目的前缀
```

永久 NodeID 不再隐含永久 VIP。地址不是身份。[INFERRED]

### 8.2 动态分配开关

建议语义：

```toml
[addressing]
dynamic = true       # false 时拒绝动态地址事务

pool = ["10.20.128.0/17"]
static-reservations = "static-addresses.signed"
```

`dynamic = false`：只接受签名静态地址，所有路由仍自动安装。

`dynamic = true`：静态节点直接使用固定地址；动态节点自动申请地址；没有静态节点时就是纯动态。无需额外 `hybrid = true`。[INFERRED]

### 8.3 动态地址事务

```text
ALLOCATE(SessionID, ClientNonce, preferred-address?, reservation-key?)
→ ASSIGN(address, prefix, LeaseID, epoch, issued-at, expires-at, allocator)
→ ACK(LeaseID, epoch)
→ RENEW(LeaseID, epoch, SessionID)
→ RELEASE(LeaseID, epoch)
→ REVOKE / EXPIRE / RECLAIM
```

必须绑定会话、租约 epoch 和分配者，防止旧会话重新声明地址。ACK 前不发布可路由所有权；已提交但未收到 ACK 的分配要能幂等恢复或等待明确的回收期限。[INFERRED]

### 8.4 静态保留与冲突

- 静态保留地址不得进入普通动态空闲池。
- 新静态配置与活跃动态租约冲突时，不得简单覆盖：应撤销/等待旧租约失效，再激活静态分配。
- 动态池扩容/缩容必须带网络策略 epoch。
- 已回收地址只有在旧会话、旧路由、旧授权和必要的隔离期全部失效后才能重用。
- 地址冲突检测是辅助手段，不可替代权威租约账本。

### 8.5 多 Core 基础分配

默认给不同 Core 分配互不重叠的动态池。每个 Core 可独立分配自己的池，不要求每次分配都与全部 Core 共识。[INFERRED]

```text
Core A: pool A, allocator epoch A
Core B: pool B, allocator epoch B
Core C: pool C, allocator epoch C
```

地址租约携带 allocator identity/epoch，其他 Core 和节点通过签名目录获得有效分配声明。网络分区时，不重叠池避免两个 Core 将同一普通动态地址分给不同客户端。[INFERRED]

### 8.6 地址粘性与跨 Core 保留

“每次能连接”与“切换 Core 后仍保留同一动态地址”是两个能力：[INFERRED]

- 默认动态：允许切换后换地址，以简单和不重复为优先。
- 设备预留：由网络静态预留表保证固定地址，适用于需要稳定 IP 的设备。
- 可迁移动态租约：需要全网唯一租约登记、fencing、单调 epoch 和明确的故障接管规则；作为后续增强，不在基础版偷偷承诺。

## 9. 自动网段路由与系统网络管理

### 9.1 自动路由适用于所有地址模式

无论地址来自静态配置还是动态分配，Route Manager 都应自动：[INFERRED]

- 创建/接管 Boreas 所有的 TUN；
- 配置本机地址和 MTU；
- 添加覆盖网网段路由；
- 添加本机接受且获授权的远端网段路由；
- 在地址、Core、路由 epoch 或租约变化时更新；
- 退出时只清理自身创建且仍匹配的对象。

不再要求管理员为每个远端 VIP 逐条添加 `/32`。

### 9.2 路由意图

配置只描述本机意图，例如：

```toml
[routing]
accept-overlay = true
accept = ["192.168.10.0/24"]
advertise = ["192.168.2.0/24"]
allow-default = false
```

实际可安装路由为：

```text
本机接受意图 ∩ 当前网络策略 ∩ 对端有效 RouteGrant
```

Core 推送路由本身不是客户端本机授权；本机配置愿意接受也不是对端有权导出该网段的证明。[INFERRED]

### 9.3 系统冲突与安全

- 安装前检查与物理接口、LAN、管理地址、默认路由及现有策略路由的冲突。
- 不覆盖非 Boreas 所有的地址、路由、规则或接口。
- 使用独立路由表/metric/规则时须明确所有关系。
- 默认路由、管理网段和可能切断 SSH 的变更需要显式开关与预检。
- 原子切换失败时回滚本事务已安装对象，不用“清空所有路由”恢复。
- 重启后根据持久状态和当前签名 epoch 对账，不盲信旧路由仍有效。

### 9.4 权限隔离

路由配置可由受限特权 helper 完成，主进程保持非 root。helper 只接受经过主进程验证的窄操作，例如创建指定 TUN、添加指定地址/前缀，不提供任意 shell 或任意 netlink 请求。[INFERRED]

系统自动路由不等于主程序必须拥有完整 CAP_NET_ADMIN。[INFERRED]

### 9.5 数据面不受宽泛路由影响

系统存在 `10.20.0.0/16 dev boreas0` 只表示把该网段包交给隧道，不表示整个网段都获业务许可。数据面仍验证：[INFERRED]

- 当前 Session 和 E2E；
- 当前源地址租约/静态地址使用许可；
- 目标 Edge 的接入撤销和长期身份吊销状态；
- 目的前缀和路由授权；
- 身份/授权 epoch 是否仍有效。

## 10. 一次性入网链接

### 10.1 服务端定义邀请

管理员配置：

- 显示名称、备注；
- 设备模式或共享组模式；
- 网络与允许的 Core；
- 静态地址、地址预留或动态分配；
- ACL、可访问/可发布前缀；
- 身份有效期；
- 邀请有效期；
- 成功入网次数；
- 最大并发会话等组策略。

服务端创建邀请记录并输出一条链接。根私钥和 CoreOperational 私钥不进入链接。[INFERRED]

### 10.2 链接语义

链接应包含：

- 明确的 `boreas-enroll` 方案或受控深链；
- 协议版本；
- Direct 或 WSS endpoint；
- NetworkRoot 公开 pin/fingerprint；
- 必要时自签 WSS CA 或服务器公钥 pin；
- 邀请 ID；
- 高熵邀请秘密，推荐放 URL fragment；
- 用于客户端展示的非秘密元数据（可选）。

显示到期时间和次数只是提示，真正限制必须由 Enrollment Authority 持久化执行。[INFERRED]

### 10.3 客户端一键流程

```text
解析并显示网络/服务器信息
→ 检查本地是否已有同一安装的恢复记录
→ 本地生成设备私钥与事务 ID（安全持久化）
→ 连接复用的 Direct/WSS 入口
→ 验证外层服务器和 NetworkRoot pin
→ 打开 ENROLL 流
→ 提交邀请证明、公钥、CSR/PoP、事务 ID
→ 服务端原子声明邀请次数并绑定该公钥/事务
→ 受限签发或注册组会话
→ 返回签名身份、网络材料、静态地址/动态策略和 endpoint 能力
→ 客户端本地验签
→ 原子写入配置与私钥
→ 启动服务，建立正式 Session
→ 配置 TUN、地址和授权路由
→ 完成真实业务健康检查
→ 确认已交付
```

安装失败可以重试同一事务，但不能把“激活服务”当成“业务已成功”。最终验收必须检查真实 Session、地址、路由和双向测试流量。[INFERRED]

一次性链接可以指向 `direct://IP:port` 或 `wss://domain/path`，二者走同一 Enrollment 流并生成相同的自包含 Edge TOML，唯一区别是最终 endpoint。Direct 邀请不依赖 WSS、域名、CDN 或随机 URL 路径。[INFERRED]

### 10.4 次数与幂等

次数指成功绑定的新入网主体数，不是 TCP/HTTP 请求次数。[INFERRED]

持久状态：

```text
AVAILABLE
→ PREPARED(invite, transaction-id, exact-request-hash, public-key)
→ ISSUED(exact-signed-result-hash)
→ DELIVERED
```

规则：

- 相同事务 ID、相同原始请求和相同公钥的重试返回相同结果；
- 不同设备/公钥不能借助重试绕过次数限制；
- 响应丢失不能导致客户端永久失去入网结果；
- 恢复结果可有独立、有限的恢复窗口，不能无限延长邀请可用性；
- 成功次数、声明、签发和交付分别记录；
- 过期、撤销、耗尽均须原子判断；
- 写入/fsync 失败不得报告成功。

当前仓库 `docs/enrollment/README.md` 已有 PREPARED/ISSUED/DELIVERED、CSR 哈希绑定、邀请秘密和恢复窗口的草案模块，但它明确不是在线 EnrollmentService；缺少生产 CSR/PoP、邀请认证、签发集成、跨主机 fencing 与完整故障验证。[KNOWN] 可以复用其事务思想，不能直接当作现成功能接线。

### 10.5 在线签发权限

独立设备自动签发需要 NetworkRoot 授权的受限 Enrollment/IdentityAuthority 在线密钥，其范围必须限制为：[INFERRED]

- 指定 NetworkID；
- Edge 角色；
- 允许的 Core/地址范围；
- 允许的身份期限；
- 邀请策略指定的 ACL；
- 不得签发 Core、改变根授权、扩大自身范围或发布业务路由。

NetworkRoot 和更高层身份根私钥保持离线。共享组模式可只签发 SessionGrant，不签唯一设备身份。[INFERRED]

### 10.6 多 Core 邀请

邀请默认绑定一个 Enrollment Authority。其他 Core 可作为复用入口转发请求，但由该 Authority 原子核销和签发。[INFERRED]

这样避免分区时两个 Core 分别消耗同一邀请。Authority 故障只影响新入网，不应拖垮已有静态地址或动态地址客户端的正常认证、接入、续租和业务。[INFERRED]

### 10.7 软件信任与脚本边界

邀请链接只授权网络入网，不授权执行服务端即时提供的任意脚本。安装程序来自独立可信发布渠道并验证签名；网络根与软件发布根保持分离。[INFERRED]

## 11. 冷启动、长期离线与恢复状态机

### 11.1 所有客户端共用的连接路径

```text
读取长期身份/共享组凭据、网络配置和持久状态
→ 连接所选 Core 的 Direct/WSS 入口
→ 验证 Core、NetworkRoot 和客户端凭据
→ 建立全新 Session，启用统一多路复用
→ 必要时通过 PUBLIC 流刷新 Roots/Policy/Status
→ 通过 CONTROL/ATTACH 流建立或更新当前 Attachment
→ 地址分支：
   ├─ 静态：验证签名固定分配及当前会话的地址使用许可，不发送 ALLOCATE
   └─ DHCP：通过 ADDRESS 流申请或续租，取得当前 DynamicLease
→ 自动创建/配置 TUN、地址和授权网段路由
→ 建立新的 E2E 与业务流
```

所有分支均由当前 Core 在同一连接中完成，不要求客户端另行访问 StatusSigner、Attachment 服务或独立 DHCP 端口。[INFERRED]

静态地址客户端和 DHCP 客户端只在地址分支不同。身份认证、接入、当前授权、错误分类、E2E 和重连资格完全相同。[INFERRED]

### 11.2 长期离线后的恢复

- 长期凭据未过期、未被吊销且接入未被撤销时，无论静态还是动态，都允许重新连接；接入撤销必须显式重新授权。
- 静态客户端重新取得当前 Attachment 后沿用原固定地址。
- 动态客户端优先幂等续租或恢复原租约；原租约确已回收时申请新地址，不要求重新安装或重新入网。
- 旧 Session、旧 Attachment、旧随机数、旧密文和旧 E2E 密钥不复活。
- 当前 Core 不可用时按已签名 endpoint 策略切换；切换不能免除目标 Core 的身份与授权验证。
- 动态分配器或地址池暂时不可用，只影响需要新地址/续租的客户端；静态地址客户端不因此被拒绝接入。

失败分类必须区分：传输不可达、服务器身份错误、网络根错误、长期身份过期/吊销、在线状态过期、接入拒绝、地址池耗尽、地址冲突、路由冲突、业务未授权。[INFERRED]

### 11.3 多 Core 故障

- endpoint 失败不等于网络身份不可信。
- 同一 Core 的 Direct/WSS 可按策略重试，但 WSS 失败不静默降级成未经配置的 Direct。
- 切换到其他 Core 必须重新绑定目标 Core 身份和当前授权。
- 动态地址是否保留按第 8.6 节的地址模式执行。
- 控制流可迁移，业务流明确失败并重建，不能把旧密文和旧流状态直接接到新 Core。
- 恢复的 Core 先同步撤销账本；已撤销的 Edge 不得借 Core 重启、故障切换或旧配置重新接入。

## 12. 签名目录与 endpoint 重构

当前按 Service 分别发布 URL 的方式取消，改为发布 Core endpoint 集合及能力声明：[INFERRED]

```text
CoreEndpointSet
- NetworkID / PolicyHash
- CoreIdentity / IdentityGeneration / IdentityHash
- EndpointSetSequence / IssuedAt / ExpiresAt
- Direct locators[]
- WSS origins + paths[]
- capabilities
- priority / region / capacity hints
```

能力可以表达该 Core 是否提供动态地址、邀请签发等业务能力，但 **任何启用的 Direct/WSS 传输入口都应能处理所有会话类别，或明确转发到责任 Core；不能要求客户端发现同一 Core 的第六个端口。**[INFERRED]

安全和寻址约束：

- endpoint 必须绑定确定的 NetworkID 和 CoreIdentity；
- 一个 WSS 域名后可转发多 Core，但目标 Core 必须由协议显式绑定，不能用 URL 猜测；
- 能力声明不授予成员资格或业务权限；
- 匿名公开对象、私有目录对象和业务对象仍有不同可见性；
- 配置可包含签名固定 endpoint 和静态地址，但客户端仍通过当前 Core 完成认证、Attachment 和地址使用许可；地址来源不改变安全边界。

## 13. 配置模型

### 13.1 Core：一个逻辑配置

#### 13.1.1 默认就是单文件启动

```sh
boreas /etc/boreas/core.toml
```

Core 的节点私钥、受限签名授权、NetworkRoot pin、网络策略、Direct/WSS listener、WSS 证书、静态地址、DHCP、路由、入网和撤销权限均属于这一个逻辑配置，不再要求用户拼装材料目录与外部脚本。[INFERRED]

#### 13.1.2 单文件 Core 示例

```toml
version = 4

[node]
role = "core"
private = "<core-private-credential>"
root-grant = "<scoped-core-operational-grant>"
revocation-grant = "<network-wide-edge-access-revoker-grant>"

[trust]
network = "<network-id>"
root-pin = "<network-root-public-pin>"
policy = "<signed-public-network-policy>"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.com"
random-path = true
fallback-page = true
certificate-chain = "<public-wss-certificate-chain>"
private-key = "<wss-private-key>"

[addressing]
dynamic = true
pool = ["10.20.128.0/17"]
static = ["10.20.1.8/32=device-example"]

[routing]
accept-overlay = true
allow-default = false

[enrollment]
enabled = true
# 只引用受限在线签发授权，不包含 NetworkRoot 私钥。

[limits]
sessions = 256
streams-per-session = 64
public-streams = 16
buffer-bytes = 33554432
```

不需要 listener `kind`、外部身份/证书路径列表、邻居图、Attachment/Recovery 端口、TUN 预配脚本、路由脚本或 state-dir 字段。仅启用 Direct 时删除 WSS 块；仅启用 WSS 时删除 Direct 块。[INFERRED]

`static` 和 `root-grant` 等字段只展示逻辑归属，具体编码、安全封装和是否适合明文 TOML 在协议规范阶段确定。私钥必须权限保护；大对象可采用紧凑封装，但不得通过外部文件引用重新引入多文件拼装。[INFERRED]

#### 13.1.3 可选目录：同一配置的分片视图

当 Core 配置因地址池、ACL、邀请策略等较长而需要按职责维护时，允许用一个目录代替单文件：

```sh
boreas /etc/boreas/core.toml
# 或
boreas /etc/boreas/core/
```

示例：

```text
/etc/boreas/core/
├── 00-core.toml        # 版本、node、trust
├── 10-listeners.toml   # Direct/WSS 与 WSS 证书
├── 20-addressing.toml  # 静态地址与 DHCP 池
├── 30-routing.toml     # 网段、ACL 与路由意图
├── 40-enrollment.toml  # 邀请与受限签发
└── 50-limits.toml      # 高级资源限制
```

这个目录等价于把同一个 `core.toml` 按表头拆开，不是多个服务各自读自己的配置。**所有分片先合并为同一逻辑文档，再做一次完整 schema、安全和运行时验证。**[INFERRED]

#### 13.1.4 合并规则

- 只读取目录直属的常规 `.toml` 文件，不递归，不自动包含隐藏文件、备份文件或其他扩展名。
- 按 UTF-8 文件名字节序确定顺序；编号只是可读性约定，不是优先级或覆盖机制。
- 所有分片使用同一个文档版本，顶层表和数组表遵循同一 schema。
- 同一个标量/表字段只能定义一次；重复定义是错误，**后文件覆盖前文件一律禁止**。
- 有序数组只能在一个分片中定义；确实需要跨分片扩展的数组使用显式命名和确定 ID，不能依赖目录顺序赋予网络语义。
- 不支持隐式 include、递归 include、环境变量插值或外部路径引用；缺文件、重复字段、未知字段都直接拒绝。
- 拒绝软链接、非普通文件、多硬链接和不安全权限；配置目录和文件的属主、模式及祖先目录须通过安全检查。
- 合并时固定字段规范化、无随机 map 顺序；同一组输入必须产生相同的规范文档与配置哈希。
- 配置哈希根据完整规范文档计算；运行状态、邀请和当前撤销账本不属于配置哈希。
- 启动、reload 和配置检查都使用同一合并器，不允许三条路径产生不同解释。

#### 13.1.5 可审计与故障安全

提供统一的逻辑命令，而不是要求管理员自行 `cat` 拼接：[INFERRED]

```sh
boreas config check /etc/boreas/core/
boreas config show /etc/boreas/core/ --redacted
boreas config digest /etc/boreas/core/
```

`check` 输出供本机核对的规范配置哈希、分片清单和错误定位；`show --redacted` 显示合并后的配置但脱敏所有私钥与秘密。逻辑配置的任何变更（包括更换私钥）都必须反映在配置哈希中；只改注释或拆分布局不会改变同一逻辑文档。未通过完整验证不得 reload，失败时继续使用旧的有效配置。完整配置的哈希也不写入常规日志或对外诊断。[INFERRED]

单文件与目录分片必须能够无损互转；同一逻辑配置在两种表示下的规范文档和配置哈希完全相同。[INFERRED]

#### 13.1.6 私钥、运行状态与配置分离

“单文件”指**部署配置只有一个逻辑文档**，不是把状态数据库、邀请账本、撤销日志或运行中刷新的对象塞进 TOML。私有运行状态仍由程序在系统默认受限位置管理，普通用户不配置路径。[INFERRED]

Core 的 NetworkRoot 私钥不进入 Core 配置；只保存受限 CoreOperational、EdgeAccessRevoker 或 Enrollment 授权。WSS 私钥和节点私钥属于该 Core 的秘密配置，必须防止出现在脱敏导出、日志、诊断和错误报告中。[INFERRED]

### 13.2 一个文件，一个程序，直接启动

Edge 的唯一部署制品是一个自包含配置文件。普通运行入口为：

```sh
boreas /etc/boreas/edge.toml
```

不需要额外的 `credential`、`network.conf`、materials 目录、环境变量、TUN 脚本或路由脚本。服务管理器和安装器只调用这一入口；私有运行状态由程序在自动派生的受限位置维护，不由用户配置。[INFERRED]

#### 13.2.1 Direct 动态地址 Edge

这是无需域名、CDN 或 WSS 服务端证书的完整 Edge 示例：

```toml
version = 4
endpoint = "direct://203.0.113.10:7443"

[credential]
# 本地生成的私有凭据或共享组凭据；以下为结构示意，不是实际密钥格式。
private = "<generated-private-credential>"

[trust]
network = "<network-id>"
root-pin = "<network-root-public-pin>"
policy = "<signed-public-network-policy>"
```

Direct 也使用同一认证、Attachment、多路复用、地址分配、E2E、自动路由、撤销与邀请协议。没有外层 WSS 证书不代表没有 Boreas 节点认证或数据加密。[INFERRED]

#### 13.2.2 WSS 动态地址 Edge

```toml
version = 4
endpoint = "wss://core.example.com/<random-path>"

[credential]
# 本地生成的私有凭据或共享组凭据；以下为结构示意，不是实际密钥格式。
private = "<generated-private-credential>"

[trust]
network = "<network-id>"
root-pin = "<network-root-public-pin>"
policy = "<signed-public-network-policy>"
```

#### 13.2.3 静态地址 Edge（Direct 或 WSS）

```toml
version = 4
# Direct 示例；改成 wss://core.example.com/<random-path> 即 WSS，其他完全不变。
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.8/32"

[credential]
private = "<generated-private-credential>"

[trust]
network = "<network-id>"
root-pin = "<network-root-public-pin>"
policy = "<signed-public-network-policy>"
```

**动态与静态唯一的功能性差异就是 `address`。**没有它就自动申请/续租，有它就验证固定分配；两者都自动认证、Attachment、配置 TUN 和网段路由。[INFERRED]

`policy` 可以是对规范编码公共网络策略的紧凑封装，实际签名对象可以在首次连接后刷新并持久化；配置文件中的 NetworkRoot pin 必须独立可信，不能从同一不可信 endpoint 自取后当成独立验证。[INFERRED]

#### 13.2.4 共享组 Edge（Direct 或 WSS）

只将 `[credential].private` 换成共享组凭据，其余不变。默认动态地址；如明确配置静态地址，多个并发实例不能使用同一地址。[INFERRED]

#### 13.2.5 传输选择与可选保活

```toml
# Direct
endpoint = "direct://203.0.113.10:7443"

# WSS
endpoint = "wss://core.example.com/<random-path>"
```

缺省不写保活项时，仅改 `endpoint` 即可切换。WSS 经代理时可设 `wss-ping-interval-seconds = 30`（按代理实际空闲超时选择）；Direct 可独立使用 `direct-ping-interval-seconds`。Edge 只接受当前传输的对应字段，Core 可同时设置两项。两种传输的手工部署、邀请生成、静态/DHCP 和接入授权语义一致。[INFERRED]

### 13.3 手工配置与邀请链接完全同构

一次性链接用于减少重复劳动，**不是强制 Edge 使用不可读、不可审核的生成黑盒**。安装器只负责：[INFERRED]

1. 验证邀请和服务器；
2. 本地生成私钥；
3. 完成入网和授权验证；
4. 将最终 endpoint、私有 credential、公共 trust 与可选 address 写入同一个 TOML；
5. 使用 `boreas <config>` 启动并做真实健康验收。

手工管理员可以把同样的区块直接写进该 TOML。没有“链接用户三行、手工用户十份材料”的双轨制。[INFERRED]

### 13.4 默认值与内部状态

| 需求 | 默认行为 |
|---|---|
| 是否申请地址 | 无 `address` 就动态申请，有就校验固定分配 |
| TUN | 自动创建和配置，名称可省略 |
| 网段路由 | 自动添加覆盖网段及本机明确接受的授权前缀 |
| 当前接入 | 自动建立和续期 Attachment |
| 状态恢复 | 自动刷新公共信任对象，无需用户指定状态服务 |
| 多 Core | 从配置的 endpoint 和验证后的目录选择，无需手工邻居图 |
| Direct/WSS | 由 endpoint scheme 决定，无需 listener 类型 |
| 私有状态 | 程序在配置派生或系统默认的受限状态位置维护，不放入配置明文 |
| MTU、保活、资源上限 | 使用有边界的默认值，高级场景才覆盖 |

单文件不等于整个私钥必须永远明文落盘。普通版使用 `0600` 配置文件与原子写入；支持系统密钥库/TPM 时，credential 区块可以保存受保护的句柄，但不能因此要求普通用户额外配置第二份文件。[INFERRED]

备份、复制或提交配置时，工具必须默认拒绝将含私钥的 TOML 提交到公开版本库，并提供显式的 redacted 导出。不能为了“一个文件”让日志、诊断或错误报告输出 credential。[INFERRED]

### 13.5 明确删除的普通配置概念

- listener `kind`；
- 每种服务独立 advertise；
- 手工 `[[neighbors]]` 信任图（拓扑应由签名网络对象生成）；
- 用户手填永久 VIP 与 NodeID 映射；
- 用户逐条填写对端 `/32`；
- 外部凭据、公共网络材料目录、状态路径与 TUN/路由脚本；
- 匿名恢复端口与业务端口必然不同的假设；
- 配置有效即代表业务就绪的暗示。

### 13.6 配置复杂度的硬约束

普通手工 Edge 的验收不是“配置最终能跑”，而是：[INFERRED]

- 一个自包含 TOML，内含 endpoint、私有 credential 与公共 trust/policy 区块；
- 动态地址不配置 address，静态地址只多一行；
- 没有第二份配置、外部 credential/network 文件、materials 清单、六项 listener、neighbors、Attachment、地址池、租约、状态路径和路由脚本；
- 普通启动就是 `boreas <config>`，安装器和服务管理器只负责调用这一入口；
- 不需要 OpenVPN 式逐个管理 CA、cert、key、TLS 密钥、服务端脚本的客户端体验；
- 配置可以由人直接审阅，字段错误给出明确位置和建议，不把内部对象错误直接倾倒给普通用户；
- 可选高级字段集中放置，默认值不能让普通配置退回复杂模式；
- `boreas config check` 验证自包含配置的结构、凭据和信任一致性，但业务健康仍需运行时验收。

## 14. 生命周期与安全不变量

1. 两个入口之外不存在普通节点业务/控制所必需的第三个监听端口。[INFERRED]
2. 匿名流永远不能升级成设备/组身份，也不能读取私有目录。[INFERRED]
3. 地址来源不得改变信任选择：静态地址和 DHCP 都不能绕过当前 Core 的凭据认证与 Attachment。[INFERRED]
4. 过期 Status/Attachment 不得因重发、保活、新 TCP 连接或改用静态地址而延长。[KNOWN，现有约束应保留；新协议继续执行]
5. 地址不证明身份；地址所有权来自有效 StaticAssignment 或 DynamicLease。[INFERRED]
6. 相同 GroupCredential 的客户端不得共享 SessionID、地址所有权或业务流。[INFERRED]
7. 一个流完成认证不代表其他流自动获得任意操作权限。[INFERRED]
8. endpoint locator、DNS、IP、HTTP Host、随机路径都不能授予成员资格。[INFERRED]
9. 邀请次数只在持久事务边界原子消耗，响应丢失不能产生第二个身份。[INFERRED]
10. 邀请、设备身份、Session、Attachment、AddressLease 的有效期相互独立。[INFERRED]
11. 新路由安装不改变数据面 ACL，系统路由可被本机策略进一步收窄。[INFERRED]
12. 程序只清理自己拥有且仍匹配的网络对象。[INFERRED]
13. 长期身份有效不等于旧会话长期有效；静态和动态客户端重连均使用新随机数、新 Session 和新会话密钥。[INFERRED]
14. 共享组凭据明确放弃单设备精确归因和独立吊销，不掩盖这一差异。[INFERRED]
15. 多 Core 分区期间不得出现同一地址被两个活跃会话同时拥有。[INFERRED]
16. 每个 Core 都能经 NetworkRoot 授权撤销任意 Edge；home Core 和地址来源不构成限制。[INFERRED]
17. 在线 Core 收到有效撤销后必须立即本地执行，不能等待周期发布或旧授权到期。[INFERRED]
18. RevokeAccess 与 RevokeIdentity 是不同操作，二者都不能自动恢复旧接入。[INFERRED]
19. Core 重启或恢复后必须先对账撤销账本，再接受新 Attachment。[INFERRED]
20. 撤销管理界面必须报告各 Core ACK；未确认不能声称全网生效。[INFERRED]
21. 邀请入网和手工配置必须生成同一内部节点模型，静态/DHCP 只改变地址来源，Direct/WSS 只改变外层传输。[INFERRED]
22. 普通 Edge 不得因配置便利而被要求信任来自 endpoint 的任意私有密钥、脚本或授权对象。[INFERRED]
23. Core 单文件与目录分片必须归一为同一规范文档，分片不能覆盖、隐式 include 或引入不同信任语义。[INFERRED]
24. 配置哈希不包含运行状态、邀请和撤销账本；私钥与秘密不得进入脱敏预览和诊断日志。[INFERRED]

## 15. 实施顺序

每一步先写契约、状态机与测试矩阵，再实现，不先写大入口再补安全语义。Phase A 的契约和后续验收记录从 [实施记录](docs/engineering/boreas-next-implementation.zh-CN.md) 追踪；进入实施不等于满足任何验收项。

### Phase A：协议与对象规范

- 定义 Network/Session/Stream 状态机。
- 定义独立设备/共享组的统一认证与 Attachment 状态机，禁止按静态/DHCP 分叉信任。
- 定义 Device/Group/Session 身份。
- 定义 AddressLease、RouteGrant、EndpointSet。
- 定义邀请事务和多 Core 故障语义。
- 先定义 Core/Edge 的自包含单文件配置、Core 可选目录分片和 `boreas <config>` 启动契约，再设计内部材料映射，禁止由内部结构反向决定用户配置。
- 定义分片固定枚举、严格合并、重复拒绝、安全权限、规范哈希、脱敏预览和 reload 原子性。
- 定义任意 Core 的 EdgeAccessRevoker 授权、RevokeAccess/RevokeIdentity、优先事件、ACK 与撤销账本。
- 产出消息状态图、对象关系图、错误分类和资源预算表。

### Phase B：统一传输和多路复用

- 建一个 TransportSession 抽象。
- Direct 与 WSS 进入同一 Stream 层。
- 实现 stream quota、window、背压、取消、GOAWAY 和控制保留容量。
- 完成 Edge–Core 与 Core–Core 同一实现。
- 先不迁业务，使用可控负载验证混合流行为。

### Phase C：服务迁移

- 将 Public、Enrollment、Directory、Attachment、Address 和 Business 迁为 Stream handler。
- 删除普通 listener `kind`。
- 替换 Service locator 为 CoreEndpointSet。
- 统一认证后的 epoch guard，同时保留匿名前置流程。
- 实现 Core–Core 高优先级 REVOKE 流、在线 ACK、本地即时取消和持久撤销账本。
- 删除新版中的旧六端口运行路径，不保留隐式回退。

### Phase D：身份、地址与单文件 Edge

- 移除 NodeID 必然映射 VIP 的新版约束。
- 实现静态地址表。
- 实现动态分配、续租、释放、回收、隔离期和冲突处理。
- 实现 Core 分池和地址声明。
- 实现共享组会话与地址隔离。
- 撤销时同步停止静态地址使用许可或动态租约，防止地址被旧会话继续使用。
- 手工配置与邀请配置归一到同一个自包含 TOML，动态省略 address、静态仅增加 address。
- 实现默认私有状态目录、单命令启动、私钥文件权限与 redacted 导出。
- Direct 与 WSS 使用同一个 Edge 配置 schema，只改变 endpoint，不改变认证、接入、地址或路由语义。
- Core 单文件与目录分片共用同一解析/合并器、schema、状态位置推导和启动入口。

### Phase E：自动系统网络配置

- 实现受限网络 helper。
- 实现地址、覆盖网段、授权远端网段路由事务。
- 实现冲突拒绝、回滚、退出清理和重启对账。
- 静态与动态走同一个 Route Manager。

### Phase F：一次性入网

- 完成真实 CSR/PoP 和邀请证明。
- 完成受限在线签发授权。
- 完成持久次数、幂等交付、恢复窗口和审计。
- 实现 Direct/WSS 同一 Enrollment 流；邀请可指向任一种 endpoint，生成仅 endpoint 不同的同一自包含 TOML。
- 安装器实现本地密钥生成、配置写入、启动和真实健康验收。
- 邀请生成的 TOML 必须与手工自包含 TOML 同构，不得生成普通用户无法理解的内部对象清单或引用第二份配置。
- 安装器最终只需执行 `boreas <config>`，并等待真实运行和业务验收。

## 16. 验收矩阵

### 16.1 入口与多路复用

- 仅 Direct：所有节点流程完成，无 WSS。
- 仅 WSS：所有节点流程完成，包括独立设备、共享组、静态地址、DHCP、入网和业务。
- Direct + WSS：能力一致，明确切换，无额外端口。
- Edge–Core 与 Core–Core 均通过相同实现。
- 首轮以一台 v4 Core 与一台 v4 Edge 分别通过 Direct 和 WSS 验证：从 v4 配置启动、认证、接入、取得或确认地址、双向通流；多 Core 的转发、撤销传播和故障切换另做多节点验收。
- 业务持续满载时控制、续租和地址事务仍在预算内完成。
- 单流零窗口、慢流、反复 RST 不阻塞全部流。
- 匿名洪泛不能耗尽认证/业务保留配额。
- 关闭、重启、GOAWAY 后无泄漏 worker、地址或路由。

### 16.2 长期离线与统一连接资格

- 静态地址和 DHCP 客户端均在长期身份有效、配置未变时自动重连，无需重新部署。
- 两种客户端均通过当前 Core 完成认证、状态同步和 Attachment，不访问额外服务端口。
- 静态客户端沿用固定地址；动态客户端能幂等续租、恢复或重新分配。
- 动态分配器暂时不可用不影响静态客户端认证、接入和业务。
- 旧 Session、旧随机数、旧密文、旧 Attachment 和旧地址租约不能重放。
- 身份/组撤销后，新连接按统一规则被拒绝，与地址来源无关。
- 过期状态能自动恢复，但过期授权不能用于业务。

### 16.3 共享凭据

- 多客户端使用相同组凭据并发连接。
- 每个客户端获得不同 SessionID、地址和 E2E 会话。
- 任一客户端断开不影响其他客户端。
- 一个客户端不能伪造另一个客户端的地址或流。
- 组吊销按设计生效；报告不宣称单设备精确归因。

### 16.4 地址与路由

- 纯静态、纯动态、混合网络全部通过。
- 动态关闭时所有 ALLOCATE/RENEW 被拒绝，静态连接不受影响。
- 静态保留与普通动态分配不冲突。
- 多 Core 分池、分区、重启后无地址双占有。
- 租约到期/释放/隔离期/重用顺序正确。
- 覆盖网段和授权远端网段自动安装。
- 未授权网段即使手工加路由也无法通过数据面。
- 系统已有路由不被覆盖，程序退出只清理自己的对象。
- 地址/Core 切换后路由与数据面 epoch 一致。

### 16.4A 任意 Core 实时撤销

- 从每一个 Core 分别撤销其他 home Core、其他接入 Core 的 Edge，均成功。
- 静态地址、DHCP、独立设备和共享组客户端均受同一撤销语义约束。
- 撤销后新 Attachment、新流、地址续租立即失败，既有业务流和接收通道被关闭。
- 本地从接收有效事件到完成取消/拒绝新流应记录真实毫秒级延迟分布，不用平均值掩盖长尾。
- Core–Core 在正常延迟和抖动下测量传播与执行时间，并分别报告网络等待和本地执行。
- 业务满载、控制排队和慢流时，REVOKE 仍能优先执行。
- 重复、乱序、旧序号、同序号冲突、伪造 Core、越权 Core 均正确处理。
- RevokeAccess 保留长期身份但禁止自动重连；显式新授权后才能恢复。
- RevokeIdentity 拒绝新 Attachment 和任何显式接入重授权，直到重新签发/入网。
- Core 离线再恢复时先同步撤销，不允许被撤销 Edge 借旧配置接入。
- 管理输出逐 Core 显示 ACK；离线/未确认 Core 明确标记为未确认，不宣称全网完成。

### 16.5 一次性入网

- 一次邀请只允许一个新设备；并发客户端竞争不能超额。
- 多次邀请只允许配置数量。
- 到期、撤销、耗尽均由服务端拒绝。
- 在请求、声明、签发、返回、交付每个点模拟超时/崩溃/重启。
- 响应丢失后同设备可恢复，不同公钥不可抢取。
- fsync/磁盘满不能虚报成功。
- 邀请内容、日志和 CDN 元数据不泄露长期私钥。
- 独立设备、静态地址、DHCP、共享组邀请均验证，Direct/WSS 各执行一遍完整矩阵。
- 入网安装最后以真实双向流量验收，而非仅 systemd active。

### 16.5A 手工配置与一键入网一致性

- 不用链接，仅一个包含 endpoint、私有 credential 和公共 trust 的 Edge TOML 即可接入。
- 静态 Edge 与动态 Edge 的配置差异只有一行 address。
- 共享组手工配置同样简洁，并发实例获得独立地址。
- Direct 和 WSS 分别用手工配置完整验证动态、静态、共享组和一键邀请，不只验证握手。
- 两种传输使用默认配置时切换只需改 endpoint，其余输入 TOML 逐字节相同；显式保活参数必须匹配 Edge 的传输。
- 一键链接生成的配置与手工配置归一，无内部 listener、材料清单或路由脚本泄漏。
- 手工配置可以离线审核、版本管理、备份和恢复，不依赖邀请仍有效。
- 普通用户不需要配置 OpenVPN 式多个证书/密钥/脚本字段。
- 配置检查能定位错误，但不得把语法成功误报为业务成功。

### 16.5B Core 单文件与目录合并

- 单个 core.toml 可直接启动，包含 Direct/WSS、凭据、公共信任、地址池、路由、入网和撤销配置。
- 仅 Direct、仅 WSS 和双入口三种配置均验证。
- 将单文件拆成目录分片后，规范文档与配置哈希相同，行为完全一致。
- 将目录分片合并回单文件也无损；不同文件系统/map 枚举顺序不影响结果。
- 重复字段、重复表、非法数组扩展、未知字段、缺失文件、隐藏文件、备份文件和递归 include 均被明确处理或拒绝。
- 文件名改变不得覆盖已有值；冲突无论排序先后都失败。
- 软链接、非普通文件、不安全权限、不可信属主和不安全祖先目录被拒绝。
- `config check/show --redacted/digest` 对单文件和目录使用同一逻辑结果。
- 脱敏预览、日志和错误不包含节点/WSS/邀请私钥或秘密。
- 分片修改后哈希变化；无效 reload 不中断旧有效配置，也不产生半新半旧状态。

### 16.6 扫描与 WSS

- 普通浏览器访问返回预期静态页。
- 已知/未知路径和不同认证失败的响应不泄露敏感对象。
- 随机路径轮换不破坏正常节点发现和重连。
- 邀请 fragment 不进入普通 HTTP 请求路径和访问日志。
- CDN 缓存不缓存私有响应。
- WSS 失败不自动降级到未授权 Direct。
- Direct 与 WSS 均验证：Edge 按自己间隔发 Ping，Core 只回 Pong；Core–Core 两端以不同间隔独立发 Ping，业务流量不会重置周期，也不因对端的较长间隔误断。WSS 不叠加第二套 Boreas 心跳。
- 验证缺省 `120` 秒、短间隔、缺失或不匹配 Pong、断开后重建定时器和保活后双向通流；保活不延长 Attachment 或租约。

## 17. 主要风险与有意取舍

| 取舍 | 获得 | 代价/约束 |
|---|---|---|
| 新版不兼容旧版 | 能真正删除旧状态机和六端口模型 | 需要维护窗口，以 v4 配置重新部署 |
| 控制与业务全复用 | 一个入口、一个连接管理模型 | 必须认真实现流控、配额和取消，否则比多连接更差 |
| 统一认证与接入 | 静态、DHCP、独立设备和共享组都能用同一流程连接及恢复 | 当前 Core 必须可用；不允许因地址来源或失败而降低认证要求 |
| 地址来源正交 | 静态/DHCP 可独立开关并混合，连接规则不分裂 | 必须分别处理固定分配与动态租约的地址所有权 |
| 任意 Core 实时撤销 | 不依赖 home Core，在线 Core 收到即执行 | 传播有正常网络延迟，需优先流、持久账本、ACK 与真实延迟测量 |
| 共享组凭据 | 部署简单、多客户端共享配置 | 无单设备精确归因/独立吊销 |
| 多 Core 分池 | 动态分配简单且避免全局事务 | 默认跨 Core 可能换地址 |
| 自动网段路由 | 用户无需手算路由 | 必须做好冲突、权限和回滚 |
| 随机路径 | 降低固定特征和普通扫描噪声 | 不是安全认证，可能进入日志 |
| 一次性链接 | Edge 极简部署 | 必须可靠完成持久事务和 PoP，不能只写生成 URL |
| 手工最小配置 | 不依赖链接也可读、可写、可恢复 | 单文件含私钥，需权限保护、redacted 导出和禁止日志泄露 |
| Direct/WSS 同构 | 无 CDN 的 Direct 与 WSS 都具备全部 Edge 能力 | 必须共用协议与配置 schema，只保留必要的外层传输差异 |
| Core 单配置/可选分片 | 简单部署单文件，复杂部署按职责管理 | 必须严格合并、禁止覆盖、可互转，私钥和运行状态另行保护 |

## 18. 最终目标体验

### 静态地址组网

管理员定义设备、固定地址、访问策略和 Core endpoint；节点通过当前 Core 完成统一认证与接入后，使用固定地址并自动配置网段路由。长期离线后可直接重连，不需要 DHCP，也不需要重新部署。

### DHCP 动态组网

管理员创建一个 Edge 邀请，指定动态地址和访问策略；Edge 安装器输入一条链接，自动生成本地密钥、入网、通过同一 Core 认证与接入、取得地址、配置路由并启动。长期离线后可续租或取得新地址，连接资格与静态客户端一致。

### 共享客户端

管理员创建共享组邀请/配置，多个 Boreas 客户端使用同一组凭据并发接入，但各自有独立会话与动态地址；管理员按组控制权限和吊销。

### 即时撤销

管理员可在任意 Core 撤销任意 Edge 的接入许可或长期身份。在线 Core 通过 Core–Core 优先事件流接收、验证并立即执行，管理界面显示逐 Core ACK。接入撤销需要显式重新授权，身份吊销需要重新签发或入网，均不自动恢复。

### 手工配置

管理员不需要邀请链接，也能在一个自包含 TOML 内写 endpoint、credential 和公共 trust；动态无需 address，静态只加一行。Direct 使用数字 IP:port，WSS 使用域名/随机路径，其他配置完全一致。执行 `boreas <config>` 后，TUN、地址、接入和路由均自动完成。

### Core 配置

默认只有一份自包含 core.toml，执行 `boreas <config>`。配置较复杂时可以拆进一个目录的多个 TOML 分片，启动时按确定规则合并为一个逻辑文档；两种表示可互转、配置哈希一致，不需要外部材料目录、网络脚本或多份独立配置。

### 运维者看到的外部网络

```text
Direct: TCP 7443（可选）
WSS:    TCP 443（可选）
其他:   无
```

所有内部安全对象、服务状态机、地址与路由复杂性留在受测试的实现和自动化工具中，不再转嫁给每台 Edge 的配置者。
