# Boreas Next v4 BID-1/BID-2 内层通道独立审查

**状态：独立审查稿 / 未冻结 / 未实现 / 未验收。**

审查基线为 `8bde51f5e4d0e32b2eb5d3addd37f0e7088f833b`；工作树另有未提交的 v4 文档与代码。
本文只新增本文件，不修改其他文件、不切换分支、不提交、不推送；没有在本地编译，没有运行
`cargo check/test/clippy`，没有联网，也没有运行任何握手。因此本文的所有“可行/不可行”都是
**代码与契约证据上的判断**，不是实测结论；CI 与样机没有跑过。

审查对象：

- `docs/protocol/boreas-next-session.md` §2–§5、§12（以下称“会话契约”）；
- `docs/protocol/boreas-next-lifecycle.zh-CN.md` §2、§5、§8（以下称“生命周期契约”）；
- `crates/boreas-crypto/src/backend.rs`、`crates/boreas-crypto/tests/openssl_mtls_handshake.rs`；
- 本次新增的 test-only `crates/boreas-crypto/src/backend/next_channel.rs`（仅 exporter seam）；
- `crates/boreas-tunnel/src/tls.rs`、`crates/boreas-tunnel/src/openssl_inner_tls.rs`；
- 基线 PKI/证书代码、v4 配置模型、`Cargo.toml`/`Cargo.lock` 与 `rust-tls` 构建选项。

代码行号按基线提交 `8bde51f5`；`docs/protocol/boreas-next-*` 是工作树未提交稿，
其行号按当前工作树，提交后可能移动。

标注约定：`[事实]` 可在本仓库当前文件/基线提交中逐行核对；`[缺口]` 是当前实现或当前契约
不满足、本文不声称已满足的性质；`[建议]` 是需要负责人裁定的方案；`TO VERIFY` 是只掌握上游
资料、尚未在本机仓库看到可编译/可运行证据的第三方能力。

---

## 0. 结论先行

1. **方向可行，但不能说“现有 backend 已经可以”。** 同一套固定 TLS 1.3 profile
   （TLS 1.3 only、`X25519MLKEM768`、`mldsa65`、仅两种 TLS 1.3 AEAD、禁票据/0-RTT）
   在协议层可以同时承载 Direct/WSS 与 Core–Core、Edge–Core、public/anonymous、enrollment；
   但当前 `backend.rs` 是**强制双向 mTLS**、**调用方自备信任锚**、**没有 exporter**、
   **没有 Root/目标 Core 绑定**、**没有 Group/Anonymous 主体类型**，且没有接到
   `InnerTlsConnector/Acceptor` 的生产 seam。把它直接当 BID-1 的通道会失败关闭，不会成功。
2. **没有发现密码学硬冲突。** 现有 backend 没有自造 KEX/KDF/AEAD；固定组、固定签名算法、
   禁票据/0-RTT、全链 ML-DSA 检查都在代码里。把“服务器认证、可选客户端证书、标准 exporter、
   Root/目标绑定”加上去属于配置与准入层工作，不是新密码原语。
3. **真正的阻塞是“引导信任”和“class 区分”，不是 TLS 本身。**
   - 当前 NetworkRoot 只有 Ed25519/ML-DSA 公钥，没有 X.509 根证书；TLS 信任锚实际是
     `identity-ca.pem`（IdentityAuthority 的自签 CA），不是 root。只给 root pin + policy +
     endpoint 的新客户端无法用标准链验证把服务器证书接到 root。
   - 当前 backend 服务端固定 `PEER | FAIL_IF_NO_PEER_CERT`，匿名客户端没有证书就完不成握手；
     enrollment 客户端也没有“可被服务端接受但不必链到 Root”的客户端证书路径。
   - 当前客户端配置没有目标 Core 字段；`HELLO.target_core` 只在服务端校验“是不是我”，
     不能证明“是不是客户端想要的那个 Core”。
4. **BID-2 只能由真正的跨端 exporter（或等价的已评审 transcript）关闭。**
   现有 `PqWgStream` 不保存/不暴露握手 transcript；审查时 `backend.rs` 没有任何 exporter 调用。
   不能用 hash、nonce、`transport_id` 或“双方各自本地 secret”代替。TLS exporter 是标准
   RFC 8446 接口；2026-12-06 lead 已查证 docs.rs 的
   [`SslRef::export_keying_material`](https://docs.rs/openssl/0.10.82/openssl/ssl/struct.SslRef.html#method.export_keying_material)
   存在安全封装 `(out: &mut [u8], label: &str, context: Option<&[u8]>) -> Result<(), ErrorStack>`。
   这解决了“API 是否存在”的未知，不等于本仓库已编译/已跑通；本次只新增 test-only
   `backend/next_channel.rs`，BID-2 仍保持 open，直到真实测试与运行时接入。
5. **建议分两步：先做不开放 runtime 的 seam 与样机，再决定是否让 class C 也改用 TLS。**
   若目标是真正的“一种内层通道”，class C 也必须迁移；这会改变 v4 首字节、v3/v4 判别、
   P12/N1 负例与性能基线，不能悄悄做。若只让 A/B 用 TLS，则仍是两种内层通道，必须显式选择、
   不能嗅探、不能回退。两条路都不能保留明文/TOFU/v3 回退。
6. **当前不能验收。** `rust-tls.yml` 只在 Linux x86_64 上以 OpenSSL 4.1.1 构建并跑
   `boreas-crypto`/`boreas-tunnel` 测试；本机没有跑。`work/boreas-next` 的 push 不触发该
   workflow，必须走 PR 的测试合并提交。`skipped` 不算通过。

---

## 1. 现有事实与证据链

### 1.1 BWG3：class C 的现状，也是 A/B 缺口的原因

| 事实 | 证据（本仓库真实函数/常量） |
|---|---|
| BWG3 魔数 `BWG3`，消息 `MSG_INIT=1`/`MSG_RESP=2` | `crates/boreas-crypto/src/pq_wg.rs:53-55` |
| X25519 + ML-KEM-768、ML-DSA-65、AES-256-GCM、HOP/E2E 域分离 | `pq_wg.rs:43-51,734-760,855-1025` |
| 双方先按 `SHA-256(SPKI)` 查本地已知身份；查不到即 `UnknownPeer` | `pq_wg.rs:873-884,951-957,1094-1100`；`openssl_inner_tls.rs:59-71` |
| 发起方签名由接受方验，响应方签名由发起方验 | `pq_wg.rs:1102-1104,960` |
| `PqWgParameters.tls_free = true`；`InnerTlsSession::is_tls_free()` 依赖它 | `pq_wg.rs:1015,1222`；`crates/boreas-tunnel/src/tls.rs:167-176` |
| `PqWgStream` 字段里没有握手 transcript，也没有访问器 | `pq_wg.rs:1338-1366,1429-1435` |

**推论（会话契约 §2.2 的前提）**：BWG3 只能与 Core 已经知道的身份握手。新设备、共享组首次
入网、匿名访客都不在已知 SPKI 集合里，因此 A/B 不能靠 BWG3 建立。这不是配置问题。

### 1.2 现有 OpenSSL TLS 1.3 backend：严格但只完成“握手引擎”

`crates/boreas-crypto/src/backend.rs` 在基线提交中已存在（`git ls-tree HEAD` 可见 blob），
工作树未修改；但它是否在 CI 真实通过，本文没有本地证据。

| 事实 | 证据 |
|---|---|
| 固定 `X25519MLKEM768`、`mldsa65`、`TLS_AES_256_GCM_SHA384`/`TLS_CHACHA20_POLY1305_SHA256` | `backend.rs:34-36,493-529,992-999` |
| TLS 1.3 同时作 floor/ceiling | `backend.rs:509-514` |
| `NO_TICKET`、session cache off、`set_num_tickets(0)`、`set_max_early_data(0)` | `backend.rs:531-548` |
| 服务端 `SslVerifyMode::PEER` + `SslVerifyMode::FAIL_IF_NO_PEER_CERT`；客户端 `PEER` | `backend.rs:565-570` |
| 调用方提供 `trust_anchor_pem`，只装这个锚；不装系统根 | `backend.rs:54-71,550-570` |
| 全链每张证书必须是 ML-DSA-65 SPKI + ML-DSA-65 签名 OID；链总长 ≤ 4 | `backend.rs:598-642` |
| 握手完成后才创建 `EstablishedStream`；`verify_result==OK` 才返回 | `backend.rs:783-821` |
| 协商事实由 `validate_negotiated` 再检查；`resumed` 用 `SSL_session_reused` 读，`zero_rtt` 固定 false | `backend.rs:823-868` |
| **审查时没有 exporter**：全仓库 `export_keying_material`/exporter/`SSL_export` 搜索无实现；只有文档提到“需要 exporter”。本次新增的 `backend/next_channel.rs` 只是 test-only seam | `docs/protocol/boreas-next-session.md:270,738,897`；`docs/engineering/boreas-next-implementation.zh-CN.md:31`；`crates/boreas-crypto/src/backend/next_channel.rs` |
| **没有“服务器认证、客户端无证书”模式**：客户端构造要求本地证书+私钥；服务端验证模式固定要求客户端证书 | `backend.rs:64-71,128-176,565-570` |

**关键判断**：这个 backend 是“严格 mTLS 握手引擎”，不是“BID-1 通道”。审查时它没有
Root 授权映射，没有目标 Core 绑定，没有匿名/enrollment 主体，没有 exporter，也没有接入
`InnerTlsConnector/Acceptor`；本次只新增了 test-only exporter seam，不改变这个判断。
它可以被复用，但不能被当成已完成。

**既有 backend 的三项“已知但未在本机读 API”**（不是 BID-1 新引入，仍须在评审记录中保留）：

1. `rust-openssl 0.10.82` 没有安全的 negotiated-group getter；当前实现用“上下文只提供
   一个组，握手成功即只能是该组”的约束论证（`backend.rs:516-520`），不是 wire 读数。
2. `set_sigalgs_list("mldsa65")` 只约束 `CertificateVerify`，不设置
   `signature_algorithms_cert`；当前实现对验证链逐张检查 SPKI/签名 OID 来补（`backend.rs:611-642`）。
3. `SSL_session_reused` 通过 `openssl-sys` FFI 读取（`backend.rs:854-868`）。exporter 不在
   这个 FFI 类别：2026-12-06 docs.rs 查证 0.10.82 有安全
   [`SslRef::export_keying_material`](https://docs.rs/openssl/0.10.82/openssl/ssl/struct.SslRef.html#method.export_keying_material)；
   本次 `backend/next_channel.rs` 使用该安全方法。前两项的第三方接口/行为仍 **TO VERIFY**，
   不能因为“测试里有断言”就当成 wire 级独立证据。

### 1.3 测试/PoC 证据：有真实握手，但没有覆盖 BID-1 的关键负例

`crates/boreas-crypto/tests/openssl_mtls_handshake.rs` 共约 1950 行，真实生成临时
ML-DSA-65 PKI，并通过 `UnixStream`/`WsByteStream` 做正负例：

| 已有证据 | 位置 |
|---|---|
| Rust↔Rust mTLS、peer 叶证书 DER 一致、ping/pong + 32 KiB、连续三次无 resumption | `openssl_mtls_handshake.rs:939-1041` |
| 在 `WsByteStream` 上做分片/合并的 TLS 字节流；不是 HTTP Upgrade/WSS | `openssl_mtls_handshake.rs:1052-1140` |
| 错误信任锚（两端）、过期客户端证书、畸形/截断密文、pq1024/RSA/密钥不匹配 | `openssl_mtls_handshake.rs:1321-1509` |
| 用 `s_client` 对 Boreas acceptor 做正例与负例：无客户端证书、仅经典组、错误 AEAD、TLS 1.2 | `openssl_mtls_handshake.rs:1593-1667` |
| 断言 `resumed == false`、`zero_rtt == false`，但**没有发起**票据/0-RTT 尝试 | `openssl_mtls_handshake.rs:780-810`；该文件自述限制在 55-58 行 |

**缺口**：没有 exporter 测试；没有“客户端拿上一次票据尝试 resumption”的负例；没有
`-early_data` 负例；没有“只给 root pin 的新客户端”引导测试；没有匿名/enrollment/Group；
没有目标 Core 重定向负例；没有生产 PKI 的 Root→IA→叶完整链验证测试（测试用的是自建
`TestPki` root 直接签叶，不是生产的 NetworkRoot→IdentityAuthority→叶）。`tools/crypto-poc/run-openssl-mtls.sh`
是 CLI 同实现 PoC，使用
`-no_ticket -num_tickets 0`、`-groups X25519MLKEM768 -sigalgs mldsa65`（`127-130,151-152`），
也不是 BID-1 的 Root/目标/匿名测试。

### 1.4 PKI 事实：root 是“公钥 pin”，不是 X.509 根证书

| 事实 | 证据 |
|---|---|
| `init_ca_dir` 生成 NetworkRoot 的 Ed25519 + ML-DSA 密钥，但没有生成 root 的 X.509 证书 | `crates/boreas-pki/src/provisioning.rs:391-415` |
| 生成的是 IdentityAuthority 的**自签** ML-DSA CA 证书 `identity-ca.pem` | `provisioning.rs:410-415,426-434`；`build_mldsa65_ca_cert` 在 1356 行附近 |
| NetworkRoot 通过 `RootAuthorizationCandidate` 授权 IA 的 Ed25519/ML-DSA 公钥，`purpose=Identity`，`Scope::Identity{roles,home_cores}` | `provisioning.rs:436-469`；`crates/boreas-pki/src/root_authorization.rs:56-70,382-432` |
| 叶证书 CN 为 `node-<id>.boreas.internal`，TLS 证书本身不携带 role/net_id/generation | `provisioning.rs:636-648` |
| role/net_id/node_id/generation/VIP 在 IA 签名的 `NodeIdentity` 对象里；其 `identity_pub_mldsa` 是 raw 公钥，现有本地校验与叶证书 raw 公钥逐字节比对；`PkiIdentityExtractor` 则把它经 `ml_dsa_spki` 构造为 SPKI 后与叶证书 SPKI 比对 | `crates/boreas-proto/src/objects.rs:85-102,695-727`；`provisioning.rs:1074-1098`；`openssl_inner_tls.rs:373-380,631-645` |
| `RootsBundle::verify_all` 验证 root 对 IA/Status 的授权；`ManagementTrust::add_verified_issuer` 把它们变成可验证 issuer | `provisioning.rs:1032-1046`；`crates/boreas-pki/src/management.rs:378-391` |
| `ManagementTrust::verify_and_authorize` 会检查 issuer、对象类型、目标 Core、scope、序列 | `management.rs:449-459,720-732,1202-1225` |

**关键判断**：现有链路是 `NetworkRoot 公钥 pin → root 签名的 IA 授权 → IA 签名的
NodeIdentity → 叶证书 SPKI`。这是可用的**授权链**，但不是标准 X.509 链：root 没有证书；
IA 的 `identity-ca.pem` 是**自签**证书，不是 root 签发的中间证书；TLS backend 的
`trust_anchor_pem` 实际就是这张自签 IA 证书。只带 root pin 的客户端没有 IA 证书，
标准 OpenSSL 链验证无法启动；而且现有代码没有一处把 `identity-ca.pem` 的 SPKI
与 root 授权的 IA 公钥做绑定检查。`verify_material_dir_inner` 做的是“本地叶证书 raw 公钥
== 本地 NodeIdentity 公钥”，不是“IA 证书 == root 授权的 IA”。

还要说清“根签 Core membership”的准确含义：当前**没有** root 直接签名的 Core membership
对象；root 只签对 IA 的授权，Core 的 `NodeIdentity` 是 IA 签名的。把“root 授权 IA +
IA 签 NodeIdentity”称为“根签 Core membership”只能是**传递授权**，不能写成 root 直接签名。
若评审要求 root 直接签 Core membership，必须新增对象/签名域并单独评审；不能把现有
`NodeIdentity` 改名冒充。叶证书当前同时带 `clientAuth` 和 `serverAuth` EKU
（`provisioning.rs:1434-1436`），没有 Boreas 专用“用途”扩展；用途只能由 role/scope/
目标绑定和准入层表达，不能只凭 EKU 证明“这是 hop 用途”。

### 1.5 v4 配置与运行时 seam：还没有给“内层 TLS”留位置

| 事实 | 证据 |
|---|---|
| v4 Edge 只有 `endpoint`、可选 `address`、`[credential].private`；信任是 `network`/`root-pin`/`policy` | `crates/boreas-cli/src/config/v4/model.rs:369-384` |
| Core 的 `TlsMaterial` 只出现在 `[[listen]]`，且 schema 规定 `certificate-chain`/`private-key` 只允许 `wss`，`direct` 出现即 `E_LISTENER_FIELD_SCOPE` | `model.rs:400-416`；`config/v4/schema.rs:856-881` |
| 没有 `target-core`/`target-core-generation` 字段；`HELLO.target_core` 只在会话服务端与“本机”比较 | `docs/protocol/boreas-next-session.md:200-204,218-233` |
| `InnerTlsSession` 只有 `from_verified_pq_wg` 和 test-only 构造；没有 `from_verified_tls` | `crates/boreas-tunnel/src/tls.rs:147-185` |
| `check_inner_tls` 已经能对 `SessionSecurity::Tls(NegotiatedParameters)` 调 `validate_negotiated`，但生产路径没有构造它 | `tls.rs:306-324` |
| `openssl_inner_tls.rs` 只把 BWG3 接进 `InnerTls*`；OpenSSL backend 只用于测试、PKI 校验、外层 TLS 和诊断 | `openssl_inner_tls.rs:74-161,900-1006`；`backend.rs` 无 `InnerTlsConnector` 实现 |
| `PeerIdentity` 只有 `net_id/node_id/identity_generation/role`，role 是 `NodeRole`（Edge/Core/EnrollmentService），没有 Group、Anonymous、EnrollPending | `tls.rs:48-56`；`crates/boreas-crypto/src/lib.rs:28-32` |

**结论**：v4 配置当前甚至不能给 Direct listener 提供 TLS 证书/私钥；要让 Direct 走内层
TLS，至少需要“共享本地 TLS 身份”或允许 `direct` listener 带证书材料。否则只能先在 WSS
上做 TLS 内层，Direct 仍走 BWG3，这就不是“一种内层通道”。

---

## 2. BID-1：一个 TLS 1.3 profile 能否同时服务所有 class

### 2.1 可以的部分（协议层）

**可以**，前提是把它定义为“一个 TLS profile + 多种准入策略”，而不是“一个 `SslContext`
包打天下”：

- 同一个 TLS 1.3 profile 可用于 Direct 和 WSS。Direct 上它是唯一加密层；WSS 上它是外层
  TLS 之内的内层，外层仍只证明站点，不改变 Boreas 身份。
- 同一个 profile 可用于 Core–Core、Edge–Core、已知 Device/Group、public/anonymous、
  enrollment；差别在**客户端证书是否出现、出现后映射成什么主体、允许哪些流**。
- 服务器认证可以覆盖“无长期凭据客户端”：TLS 1.3 允许服务端只发送证书、客户端不发送证书；
  这仍是标准 TLS，不是明文，也不是 TOFU。前提是服务端不要 `FAIL_IF_NO_PEER_CERT`。
- 标准 exporter 可同时解决 BID-2：两端从同一次内层 TLS 握手导出同一个值，绑定
  `net_id`、目标 Core，并在 `session_id` 里与双方 nonce 结合。
- 现有 `Policy::validate_negotiated` 已经能拒绝 TLS 1.2、经典组、错误签名算法、错误 AEAD、
  resumption、0-RTT；`check_inner_tls` 已经能把这个门禁套到 TLS 会话上。

### 2.2 不能直接用的部分（当前 backend 的硬缺口）

| 编号 | 缺口 | 后果 | 证据 |
|---|---|---|---|
| G1 | 服务端固定 `PEER` + `FAIL_IF_NO_PEER_CERT` | 匿名/无证书 enrollment 客户端无法完成握手 | `backend.rs:565-570` |
| G2 | 客户端构造要求本地证书+私钥+信任锚 | 无长期凭据客户端不能只做“服务器认证” | `backend.rs:64-71,128-176,644-713` |
| G3 | 信任锚是调用方给的任意 PEM；没有 root 绑定；服务端只 `set_certificate` 叶证书，未加 IA 中间证书 | 只给 root pin 的客户端无法验证；给的 IA 证书也未被检查是否 root 授权；root 作 anchor 时客户端拿不到 IA 中间证书 | `backend.rs:54-71,550-570,576-581`；`provisioning.rs:1032-1098` |
| G4 | 审查时没有 exporter；本次只有 test-only seam | BID-2 仍不能关闭；`session_id` 无运行时跨端来源 | 全仓库搜索；`session.md:270,897`；`backend/next_channel.rs` |
| G5 | 没有目标 Core 绑定 | 客户端可能被同一网络的另一个合法 Core 接走；`HELLO` 只是声明 | `session.md:200-233`；`config/v4/model.rs:369-384` |
| G6 | 主体只有 `PeerIdentity`/`NodeRole` | 不能表达 Anonymous、EnrollPending、Group；Group 也没有 `GroupCredential` 对象 | `tls.rs:48-56`；`boreas-proto/src/objects.rs` 无 Group 主体 |
| G7 | Direct listener 禁止证书材料 | Direct 不能直接使用现有 TLS backend | `config/v4/schema.rs:856-881` |
| G8 | 没有 class 区分机制 | 无证书连接既可能是 Anonymous 也可能是 Enrollment；若都允许开 ENROLL，就破坏“不可升级/阶段隔离” | `session.md:95-99,124-137` |
| G9 | 没有接到 `InnerTlsConnector/Acceptor` | backend 只是测试/PKI/诊断资产，不是运行时通道 | `tls.rs:147-185`；`openssl_inner_tls.rs:74-161` |
| G10 | 没有实测 | 无法声称 Direct/WSS 性能、内存、握手延迟可接受 | 本文未运行；CI 未跑 |

### 2.3 复用 / 不复用清单

**可复用（语义与失败关闭性质直接可用）**

| 现有原语 | 用法 | 边界 |
|---|---|---|
| `Policy::validate_negotiated` | 握手后复核 TLS 版本/组/签名/AEAD/resumption/0-RTT | 仍要 backend 自己保证证书链和 `CertificateVerify` |
| `check_inner_tls` | 把 `InnerTlsSession` 的协商事实再套策略门禁 | 需要新增 `from_verified_tls` 才能构造 TLS 会话 |
| `PemIdentity`/`OpenSslConnector`/`OpenSslAcceptor` 的严格上下文 | 固定 profile、链检查、ML-DSA 类型检查 | 需要增加“可选客户端证书”和“anchor-only”构造，不改变密码算法 |
| `PkiIdentityExtractor` | 叶证书 SPKI 与已验签 `NodeIdentity` 的 SPKI 逐字节匹配 | 它不负责 root/IA 链验证；输入必须是已验证的 `VerifiedNodeIdentity` |
| `VerifiedNodeIdentity::from_verified_object` | 从 `VerifiedObject` + `VerifiedNetworkContext` 生成带策略绑定的主体 | 没有 unchecked 构造；仍需调用方先做 root→IA→NodeIdentity 验证 |
| `RootsBundle::verify_all` + `ManagementTrust::add_verified_issuer` | 从 root pin 验证 IA/Status 授权，建立 `ManagementTrust` | 需要新增“从服务端 bundle 构建 client trust”的入口，不能读本地 material 目录 |
| `verify_material_dir_inner` 的公钥比对顺序 | 叶证书 raw 公钥 == `NodeIdentity.identity_pub_mldsa`；先验签再绑定 | 它绑定本地目录，不能直接当网络准入函数 |
| `NextEndpoint` | v4 locator 语法；拒绝 query/fragment/userinfo/凭据 | locator 不授予信任，不能替代目标 Core |
| `StatusStore`/`IdentityEpoch`/撤销账本 | 当前世代、撤销、freshness | 握手只证明“谁”；每个操作仍要重新检查授权 |
| `journal` reserve-before-sign/fsync | enrollment 事务与一次性消费 | 新对象需要自己的域和状态，不复用 v3 文件格式 |

**不能直接复用**

- BWG3 的 `PqWgStream` 作为 A/B 通道：它的 `resolve_spki_hash` 就是 A/B 缺口本身。
- BWG3 的握手 transcript 作为 `channel_binding`：`PqWgStream` 没有暴露；不要为了 BID-2
  去改 BWG3 的内部状态来“凑”一个哈希。
- WSS 外层 WebPKI 证书作为 Core 身份：外层只证明站点。
- `PeerIdentity` 作为统一主体：它没有 Group/Anonymous/EnrollPending。
- `InnerTls*` 的历史名字当事实：生产实现里它接的是 BWG3，不是 TLS。
- v3 `AttachmentLease`、v3 `ObjectType`、v3 目录键：v4 只复用双签/持久事务原语，不复用对象。

### 2.4 Root、目标与“不能从同一 locator 自信任”

这是 BID-1 的核心安全条件，必须写成可执行顺序，而不是“验证证书链”一句：

**手工 Edge 首次只配置 root/policy/endpoint 时，服务端可被接受的条件：**

1. `root-pin` 必须来自本地独立配置/带外分发，**不能**从本次连接的对端获取后再当信任锚。
   现有恢复路径已经明确“收到的 roots/policy 永不替换 pin”（`recovery/sync.rs:1-4`），
   v4 必须沿用这个方向。
2. 客户端用 root pin 验证 `roots.cbor`（root 对 IA/Status 的签名）。任一项失败即关闭。
3. 从已验证的 IA 授权中取出 `purpose=Identity`、`Scope::Identity{roles,home_cores}`；
   必须包含 `Core` 角色和目标 Core 的 home core，且时间窗有效。
4. 服务端 TLS 链必须能接到该 IA 证书；且 `identity-ca.pem` 的 SPKI 必须逐字节等于
   root 授权里的 IA ML-DSA 公钥（SPKI DER）。**当前没有这个检查，必须新增。**
5. 叶证书公钥必须与服务端 `NodeIdentity.identity_pub_mldsa` 绑定：按现有
   `PkiIdentityExtractor` 路径，把 raw 公钥经 `ml_dsa_spki` 构造为 SPKI 后与叶证书 SPKI
   逐字节比对；或按现有 `verify_material_dir_inner` 路径，直接比对 raw 公钥。两者只能选
   一条并写进实现/测试，不能混用。`NodeIdentity` 必须由该 IA 签名，`role=Core`，`net_id`
   等于本地 pin，`node_id`/`identity_generation` 等于客户端期望的目标，VIP 由 policy overlay
   推导，未过期、未撤销、世代 current。TLS `CertificateVerify` 证明对端持有该叶证书私钥；
   这就把“证书公钥”与“内层钥匙”绑定起来。
6. 目标 Core 的来源必须是配置中的显式值，或 root/目录签名的 `CoreEndpointSet` 中的绑定；
   **不能**只由 locator 的 IP/DNS/路径推导。若配置只有 root/policy/endpoint，客户端只能
   证明“这是本网络某个被 root 授权的 Core”，不能证明“这是我想要的那个 Core”；文档必须
   如实写“目标绑定未成立”，不能把它宣传成 target binding。
7. 上述任一项缺失：fail closed。不得回退到 WSS 站点证书、DNS、IP、路径、TOFU 或明文。

这里必须区分两条不同的链，不能混写：

- **路径 A（预置 IA）**：客户端已持有 IA 证书，把它当 TLS trust anchor；root pin 只用来
  验证 IA 的 SPKI 等于 root 授权里的 IA 公钥。当前自签 IA 证书可用，但客户端需要
  “root/policy/endpoint + IA 证书”，不满足“只给 root/policy/endpoint”。
- **路径 B（root 作 anchor）**：客户端只信 root 证书；root 作 trust anchor，IA 必须由
  **root 签发**（当前是 IA 自签），IA 作中间证书，叶证书由 IA 签发。这需要改 PKI 的签发
  关系，不是只多一个 root 证书文件。

**关键缺口**：当前 PKI 没有 root 的 X.509 证书，只有 root 公钥；当前 `PemIdentity` 的
trust anchor 是 IA 自签证书；当前 v4 Edge 配置没有 target Core 字段。因此“只给
root/policy/endpoint”的首次选择**在现有材料上不能完成标准链验证**。这不是说不可行，
而是需要先做一个明确的 PKI/引导样机（见 §7 P1）。

还有一个配置/材料格式约束：`root-pin` 当前上限是 **512 B**（`config/v4/model.rs:51-52`，
`ROOT_PIN_MAX`），而一张 ML-DSA-65 root 证书按 `backend.rs` 注释是 ~5.5 KB 量级；
所以按 512 B 上限，`root-pin` 只能承载指纹/紧凑 pin（当前配置契约未定义其具体编码），
不能承载 root 证书。`RootsBundle` 里有 root
公钥但没有 root 证书；`RootsBundle::verify_all` 返回计算出的 root fingerprint 和已验证
授权，但不把它与外部 pin 比较；注释明确“caller must still bind ... to their independently
verified network context”（`provisioning.rs:224-259`）。路径 B 因此还需要两件事：

1. root 证书放进一个可独立验证的材料包（例如扩展 `roots.cbor` 携带自签 root 证书，
   其 SPKI 必须匹配 bundle 里的 root 公钥），或新增独立的 root 证书字段；
2. 客户端把 `RootsBundle::verify_all` 返回的 fingerprint 与本地 `root-pin` 比较，
   不相等即关闭。

当前代码没有这两步；这是 schema/材料包 seam，不是 TLS 本身不可行。不能假设 `root-pin`
里已经有一张可用的 root 证书。

### 2.5 class 与主体：最小鉴权区分

下表是建议的最小区分，不是已冻结协议。核心原则：**TLS 只证明“谁持有钥匙/服务器是谁”，
class 由准入层根据证书与已验签对象决定；class 一旦确定不可原地升级。**

| 场景 | 客户端长期凭据 | TLS 客户端证书 | 服务端证明 | 应用层证明 | 允许的流 | 升级 |
|---|---|---|---|---|---|---|
| A 匿名 | 无 | 无 | Root/目标 Core 链 + `CertificateVerify` | 无 | `PUBLIC`、`EVENT` | 禁止原地升级；要身份必须新建连接 |
| B 待入网 Device/Group | 邀请 secret + 本次 enrollment claim 私钥 | 可不发送长期证书；推荐服务端只认证、客户端不认证 | Root/目标 Core 链 | 邀请 secret 比对哈希 + claim 公钥 + ML-DSA 对 exporter/服务器 nonce 的持有证明；一次性消费 | `ENROLL`、只读 `PUBLIC`、`EVENT` | 成功后服务端关闭；客户端新建连接，用新凭据走 C |
| C 已知 Device | Device 长期 ML-DSA 证书/私钥 | 发送 | Root/目标 Core 链 | `NodeIdentity role=Edge` + `HELLO.mode=0` + ATTACH | `ATTACH`/`ADDRESS`/`BUSINESS` 等按 role | 不升级为 Group/Core |
| C 已知 Group | GroupCredential 长期密钥/证书 | 发送 | Root/目标 Core 链 | GroupCredential 主体 + `HELLO.mode=1`；不得把 group 写成某个 node_id | 组会话；每连接独立 transport/地址/E2E | 不升级为 Device/Core |
| C Core–Core | Core 长期 ML-DSA 证书/私钥 | 双方发送 | 双方 Root/目标链 | `NodeIdentity role=Core` 双方；目标/世代 current | `CONTROL`/`REVOKE`/受限 `BUSINESS`；**禁止 ATTACH** | 不降级为 Edge |
| 未知 Device/Group 首次 | 只有邀请 | 不得走 C | 同上 | 只能走 B；C 必须拒绝 | 仅 B | 必须重新连接 |

**最小鉴权区分（实现顺序）**：

1. 服务端先完成自己的证书链/目标校验（所有 class 共用）。
2. 客户端证书缺失 ⇒ 只能是 A 或 B；具体是 A 还是 B 必须由**不可伪造的准入选择**决定，
   不能“先当 A，收到 ENROLL 再升级成 B”。可选实现：ALPN/独立 SNI 选择 enrollment 策略，
   或要求 enrollment 客户端出示一个专门的 claim 证书；两者都必须拒绝 A→B 升级。
3. 客户端证书存在且能链到 Root/IA、SPKI 匹配已验签 `NodeIdentity`/`GroupCredential`
   ⇒ C；role/mode 不匹配即拒绝。
4. 客户端证书存在但链不可信 ⇒ 只能走 B（若 enrollment 开启且 claim 证明成立），
   绝不能降级成 A 或 C。若不想接受不可信证书，则 B 也必须走“服务端认证、客户端无证书”
   的路径；这要求 G1/G2 先解决。
5. Core–Core：双方 role 必须都是 Core；任何一方 Edge 即拒绝；Core 开 ATTACH 即拒绝。
6. 每条 `STREAM_OPEN` 仍按会话契约 §6.2 重新检查 class/capability/epoch；TLS 认证不自动
   授予任何流。

**Group 的额外缺口**：当前 `NodeRole` 只有 Edge/Core/EnrollmentService，`NodeIdentity`
是 node 主体；没有 `GroupCredential`/Group 证书/`VerifiedGroupIdentity`。要让 Group 走
同一个 TLS 通道，必须新增组主体与证书映射；不能把 group 的 `node_id` 填成某个 DeviceID。
这是新对象工作，不是新密码。

### 2.6 阶段隔离与 exporter

- **阶段隔离**：A/B/C 的 class 在准入完成时固定；没有帧可以改 class；没有“同一连接补认证”。
  enrollment 成功必须 GOAWAY/关闭，客户端新建连接；不得复用 `transport_id`、TLS 会话、
  密钥或流。TLS 1.3 没有 renegotiation，但 KeyUpdate 仍可能发生；KeyUpdate 不得改变主体或
  class。禁止 session resumption 把旧 class/旧 nonce 带回来。
- **exporter**：`channel_binding = TLS exporter`（RFC 8446 §7.5），标签/上下文固定，上下文
  至少包含 `net_id`、目标 Core、协议/profile 版本这些握手前已知的值；两端必须得到同一
  32 字节值。双方 nonce 由生命周期契约 §5.3 的 `session_id` 另行绑定，**不能**把 nonce
  当成 exporter 的替代品，也不必强行塞进握手上下文。**不能用 hash、nonce、
  `transport_id`、单侧 secret 代替**；没有 exporter 就不开放依赖绑定的场景。
- **API 查证更新（2026-12-06）**：lead 查证
  [`SslRef::export_keying_material`](https://docs.rs/openssl/0.10.82/openssl/ssl/struct.SslRef.html#method.export_keying_material)
  在锁定版本 0.10.82 存在，签名是
  `(out: &mut [u8], label: &str, context: Option<&[u8]>) -> Result<(), ErrorStack>`。
  因此不再需要 `openssl-sys` FFI 的假设；本次新增的 `backend/next_channel.rs` 正是用这个
  安全 API 做的 test-only 样机。**仍未编译/运行**；若 CI 编译失败，以 CI 为准，不得改回
  自造 KDF/FFI。

### 2.7 0-RTT 与票据：正反条件

**正面条件（必须同时成立）**

1. TLS 1.3 only；固定 `X25519MLKEM768`/`mldsa65`；只允许两种 TLS 1.3 AEAD。
2. `SSL_OP_NO_TICKET` + `set_num_tickets(0)` + session cache off；服务端不签发任何 ticket。
3. `set_max_early_data(0)`；不暴露 early-data 读写 API；握手完成后 `max_early_data()==0`。
4. `validate_negotiated` 拒绝 `resumed`/`zero_rtt`；`SSL_session_reused` 读数为 0。
5. 不配置 PSK-only、不跨节点共享 resumption state、不把 ticket 当身份。

**反面条件（必须测试，当前没有）**

- 客户端用上一次 `-sess_out` 的 ticket 发起 `-sess_in`：服务端不得恢复会话；不得因为
  “没有 ticket”而静默降级到 0-RTT 或弱参数。
- 客户端发 `-early_data`：服务端不得在握手完成前处理应用数据；不得把 early data 当
  `PUBLIC`/`ENROLL` 请求；必须报告 0-RTT 未接受/直接拒绝。
- 客户端尝试 TLS 1.2、经典组、RSA 证书、ML-DSA-87：全部失败关闭。
- 任何“为省一次握手”而放宽上述条件的改动，都视为新协议，需重新评审；不能以性能为由
  打开 0-RTT。

**影响**：保持禁用意味着每次重连都做完整 ML-DSA 握手；这与 BWG3 现状相同，不是回归，
但对移动/弱网 Edge 的时延要用样机测量。若未来要开 resumption，必须另行定义 ticket 与
网络/目标/主体的绑定和反重放；BID-1 不包含这个决定。

### 2.8 硬冲突判定

会话契约 §12.2 的三条：

- (a) Direct 不加外层 TLS：内层 TLS 不违反；Direct 仍无外层 TLS。
- (b) 无预置凭据客户端也能得到服务器认证与 AEAD：标准 TLS 可做“服务器认证、客户端无证书”；
  但当前 backend 不能，且 root→IA 的引导链未成立。
- (c) PQ 承诺不降级：固定 profile 可满足；不能为了跑通改用经典组或 RSA。

**结论：没有密码学硬冲突。** 若 P1 样机证明 root→IA→叶子的标准链无法在“只给
root/policy/endpoint”的配置下成立，那就是**PKI/引导格式的硬冲突**，不是 TLS 不可行；
此时必须明确写“首次目标绑定不可用”，交回评审，不能默认明文/TOFU。

---

## 3. BID-2：`channel_binding` 的唯一合法来源

### 3.1 现状

- BWG3：`PqWgStream` 没有 transcript 字段/访问器；内部 `h` 只在握手函数局部使用。没有
  已评审的跨端值。
- OpenSSL TLS：`EstablishedStream` 只暴露 `negotiated()`、`peer_certificate()`、
  `ssl_pending()`、`into_parts()`；没有 exporter。`InnerTlsSession` 只有 `PqWg`/test `Tls`，
  没有 binding 字段。
- 生命周期契约 §5.3 明确：`channel_binding` 必须来自“已评审内层通道的 handshake transcript
  哈希 / exporter”，不能用 `transport_id`、WSS 站点证书、DNS、IP、单侧 nonce 或本地 secret。

### 3.2 关闭条件

1. 在 `EstablishedStream` 或 adapter 上增加一个受控方法，返回 32 字节 exporter 值；
   输入固定 label + context，context 包含 `net_id`、目标 Core、协议/profile 版本；
   双方 nonce 在 `session_id` 里另行绑定。
2. 两端独立计算必须相等；不同 label/context 必须不同；失败/不支持时返回错误，不能返回
   全零或截断哈希。
3. `session_id` 按生命周期契约 §5.3 派生；`transport_id` 只作关联，不进派生。
4. 负例：错误 label、错误 context、只在一端计算、把 nonce 拼进 `channel_binding`、
   用 `transport_id` 代替——全部拒绝。
5. 在 exporter 可用前，依赖 `channel_binding` 的 `AttachmentGrant`/`SessionBinding` 场景
   保持“未接通”；不得用“双方 nonce + 各自本地 secret”凑一个值。

**API 查证更新（2026-12-06）**：lead 查证
[`SslRef::export_keying_material`](https://docs.rs/openssl/0.10.82/openssl/ssl/struct.SslRef.html#method.export_keying_material)
在 0.10.82 存在安全封装（签名同上）。本次新增的 test-only `backend/next_channel.rs`
只证明类型边界和调用形状，**没有编译/运行**，也没有接到任何 runtime；BID-2 仍需真实
CI 正例（两端相等、不同 context/不同连接不复用）和负例后才能关闭。

本次新增的测试入口是
`next_channel_exporter_matches_on_both_ends_and_binds_context_and_connection`
（`crates/boreas-crypto/tests/openssl_mtls_handshake.rs`）：它只测 exporter 的跨端一致、
固定 context 变化和跨连接不复用，不是 root/target 认证测试；本地未运行。

---

## 4. 性能与生命周期影响

以下都是**估算/待测**，不是实测数字。不得引用为性能验收。

### 4.1 握手与记录开销

| 项 | BWG3 现状 | 单 TLS 1.3 内层 | 判断 |
|---|---|---|---|
| 握手消息 | `MSG_INIT` 约 1291 B + ML-DSA 签名 3309 B；`MSG_RESP` 约 1199 B + 3309 B；合计约 8.9 KiB（不含记录头） | TLS 1.3 服务器 flight 至少含 ML-DSA 叶证书（SPKI 1952 B + 证书签名 3309 B + X.509 开销）、`CertificateVerify` 3309 B；若带 ML-DSA IA 中间证书（同量级，约 5 KiB+；`backend.rs` 注释以 ~5.5 KB 的 ML-DSA root 为例）；客户端证书+CV 再加一组 | TLS 明显更重；若加入 IA 中间证书，服务器 flight 可能接近/超过 initcwnd 10；需要真机测 |
| 记录开销 | 1+4 头 + 16 tag = 21 B/记录 | TLS 1.3 5 B 头 + 1 B 内容类型 + 16 B tag = 22 B/记录 | 每记录差 1 B，可忽略 |
| 每字节 CPU | 一次 AES-256-GCM + BWG3 记录状态 | 一次 TLS 记录层 AEAD + TLS 状态机；WSS 上还叠外层 TLS | 预计 TLS 每字节略高；WSS 是双层 AEAD，必须实测 |
| 握手 RTT | 1-RTT（两消息） | TLS 1.3 1-RTT（客户端证书在同一 flight） | RTT 档相近；CPU/证书解析更重 |
| 重连 | 每次完整 BWG3 | 禁 resumption/0-RTT，每次完整 TLS | 语义相同；ML-DSA 证书链更重 |
| 内存 | `PqWgStream` 固定缓冲 + 16 KiB 记录 | `SslStream` 内部缓冲 + 证书链 + 外层 WSS 队列 | 需要重算 `CONNECTION_BUFFER_BUDGET` 与每连接预算；不能沿用 144 KiB 假设 |

`backend.rs:550-555` 的注释已经指出：把约 5.5 KiB 的 ML-DSA root 放进发送链会把 TLS 1.3
handshake flight 推过 `initcwnd=10`。BID-1 若为了 root 链而发送 root 证书，会直接撞上这个
问题；正确做法是 root 只作本地 trust anchor，IA 作中间证书/或客户端预置 IA。

### 4.2 WSS 的“外层分隔”

- Direct：内层 TLS 是唯一加密层；仍然没有外层 TLS。首字节从 `BWG3` 变成 TLS record
  （`0x16 0x03 ...`），会话契约 §2.4 的“BWG3 后第一帧判别”不再适用，必须重写 v3/v4
  判别和 P12/N1。
- WSS：外层 TLS 仍然只证明站点；内层 TLS 证明 Core/客户端。两层 TLS 的记录/CPU 叠加；
  不能把外层协商组/证书当内层事实。exporter 必须从**内层** `SslStream` 取。
- 如果只让 A/B 用 TLS、class C 保留 BWG3，则同一端口会出现两种内层首字节；必须由
  endpoint/配置显式选择，禁止嗅探分流，也禁止“先明文再升级”。这仍是两种通道，不是
  “一种”。

### 4.3 是否保留旧 E2E BWG3

**建议保留，不把 E2E 迁移塞进 BID-1。** 理由：

- E2E 只在已认证的 class C 之间建立；双方都已有已知 SPKI，BWG3 的 `resolve_spki_hash`
  不构成 A/B 缺口。
- 若 hop 改成 TLS，E2E BWG3 仍可在 TLS 之内工作；WSS 上会是“外层 TLS + 内层 TLS +
  E2E BWG3”，Direct 上是“内层 TLS + E2E BWG3”。层数比现在多一层，但 E2E 语义不变。
- 把 E2E 也迁到 TLS 需要重新定义 E2E 证书/身份、确认/重放和性能，是独立评审；不能为了
  “只有一种内层”顺手删除 BWG3 E2E。
- 因此“一种内层通道”应精确表述为“**hop 的一种内层通道**”；E2E 仍是独立层。若负责人
  要求字面上全栈一种，则必须另立 E2E 迁移条目，不能默认删旧 E2E。

### 4.4 性能验收建议

- 在 CI Linux x86_64、OpenSSL 4.1.1 上分别测 Direct/WSS、1/4 条流、8 MiB/256 MiB、
  200 ms RTT/0.1% 丢包；记录握手 p50/p99/max、首字节、吞吐、RSS、CPU、记录开销。
- 与 BWG3 基线同机同配置对比；不能拿功能测试的默认小窗口当吞吐证据。
- 不新增/不放宽 500 Mbps 门槛；如果 TLS 路径达不到，如实记录，不能降低完整性/双向要求。

---

## 5. 可并行实现但不开放 runtime 的 PR seams

以下 seam 可以并行做单测/静态审查，但都不得接 `boreas <config>` 运行时，也不得把
`version = 4` 变成默认入口。

| Seam | 位置 | 内容 | 验收 | 运行时门 |
|---|---|---|---|---|
| S1 信任与客户端证书模式 | `boreas-crypto/src/backend.rs` | 增加 anchor-only 构造、`ClientAuth::{Required,Optional,None}` 服务端模式、客户端无本地证书模式；保留固定 profile | 构造期负例；无证书服务端认证正例；有证书仍走全链检查 | feature `openssl-backend` 默认关 |
| S2 exporter | `backend.rs` + `EstablishedStream` | 增加 32 字节 exporter 方法（安全 API），固定 label/context；本次已落 test-only seam | 两端相等、错误 label/context 不等、失败关闭；API 文档已查证，编译/行为待 CI | 默认关；无运行时 exporter 时 `channel_binding` 场景不开放 |
| S3 Root/IA 链 | `boreas-pki` + `boreas-crypto` | 生成/发布 root 的 X.509 CA 证书，**并由 root 重签 IA 证书**（当前 IA 自签）使其成为中间证书；服务端加 IA 中间证书（`add_extra_chain_cert`）；或明确“客户端预置 IA 证书”路径并做 SPKI 绑定 | root→IA→叶链正例；错 IA/错 root/过期/角色越权负例 | 只做离线材料；不改生产 CA 状态 |
| S4 目标绑定 | `boreas-pki` + `boreas-tunnel` | 从 config 或 root/目录签名的 `CoreEndpointSet` 得到期望 `(net_id,node_id,generation)`；与 `NodeIdentity` 比对 | 目标错/世代旧/重定向到另一合法 Core 均拒绝 | 只在准入层；不接 CLI |
| S5 主体模型 | `boreas-proto` + `boreas-tunnel` | v4 `AuthenticatedSubject::{Anonymous,EnrollPending,Device,Group,Core}`；GroupCredential/`VerifiedGroupIdentity` | 五种主体映射；Group 不写成 node；Anonymous 不进 `PeerIdentity` | 新类型默认不导出运行时 |
| S6 内层 adapter | `boreas-tunnel/src/openssl_inner_tls.rs` + `tls.rs` | `OpenSslInnerConnector/Acceptor` 实现 `InnerTlsConnector/Acceptor`；`InnerTlsSession::from_verified_tls`；保留 `is_tls_free` 区分 | 握手→`check_inner_tls`→session 正例；BWG3/TLS 不混用 | feature `openssl-inner-tls` 默认关 |
| S7 配置 | `boreas-cli/src/config/v4` | Direct listener 的本地 TLS 身份（共享或每 listener）；root 证书公开材料（`root-pin` 512 B 不够）；`target-core`/endpoint set；enrollment 开关 | schema 正反例；Direct/WSS 同哈希；无 target 时明确拒绝/标未绑定 | 只解析/校验，不启动运行时 |
| S8 测试/CI | `crates/boreas-crypto/tests`、`crates/boreas-tunnel/tests`、`rust-tls.yml` | 新增 BID-1 负例与 exporter/0-RTT 测试；新 job 只在 PR 跑 | 全部正例+负例；artifact 带 SHA/配置/日志 | 不改变现网入口 |

并行边界：S1/S2 可先做；S3/S4 可并行；S5/S6 依赖 S1/S2 的接口；S7 只依赖 schema，不依赖
握手；S8 最后汇合。任何 seam 都不得在 `boreas <config>` 中“伪启动/自动回退 v3”。

---

## 6. 负例矩阵与 CI 平台依赖

### 6.1 必须新增的负例

| 编号 | 负例 | 期望 |
|---|---|---|
| N1 | Direct/WSS 客户端 root pin 错误 | 握手/准入失败；不回退 |
| N2 | policy 的 root fingerprint 与 pin 不符 | 失败；不替换 pin |
| N3 | IA 证书 SPKI 不等于 root 授权 IA key | 失败；不能把任意自签 CA 当锚 |
| N4 | 叶证书 SPKI 与 `NodeIdentity` 公钥不符 | 失败 |
| N5 | `NodeIdentity role=Edge` 用于 Core–Core | 失败 |
| N6 | `role=Core` 用于 Edge–Core 的 Edge 侧 | 失败 |
| N7 | 目标 `node_id`/`generation` 与客户端期望不符（重定向到另一合法 Core） | 失败；不能只凭 DNS/IP/路径 |
| N8 | 有 class C 证书但 mode=group/device 不匹配 | `POLICY_REJECTED` |
| N9 | 无客户端证书连接 class C-only 监听 | 失败（`FAIL_IF_NO_PEER_CERT`） |
| N10 | 匿名连接开 `ENROLL`/`ATTACH`/`ADDRESS`/`BUSINESS` | `RST(NOT_AUTHORIZED)`；不得升级 |
| N11 | enrollment 成功后复用同一 TLS 会话/transport 开 C 流 | 失败；必须新建连接 |
| N12 | 邀请 secret 错/过期/已用尽/claim key 不匹配 | 统一 `ENROLL_REJECTED`；不区分原因 |
| N13 | enrollment claim 重放/同一 invite 并发 | 一次成功；其余拒绝；不产生普通身份 |
| N14 | 尝试 0-RTT/early data | 不接受；握手完成后才处理应用数据 |
| N15 | 尝试用旧 ticket resumption | 不恢复；无 ticket 可发 |
| N16 | TLS 1.2/经典组/RSA/ML-DSA-87 | 失败关闭 |
| N17 | exporter label/context 不一致 | `channel_binding` 不一致；session 拒绝 |
| N18 | 外层 WSS WebPKI 证书当 Core 身份 | 失败 |
| N19 | 只从同一 locator 取 root/policy 并当信任 | 失败；pin 必须独立 |
| N20 | 未知 Device/Group 直接走 C | 失败；只能走 B |
| N21 | Core 会话开 ATTACH；Edge 会话开 REVOKE | 失败 |
| N22 | Group 证书把 `node_id` 填成某 DeviceID | 失败；组是独立主体 |
| N23 | 自签客户端证书在没有 enrollment 证明时被接受 | 失败；不得降级为 A/C |

### 6.2 CI 事实与平台依赖

- `[事实]` `rust-tls.yml` 的 `openssl-rust-mtls` 跑在 `ubuntu-24.04`，从源码构建
  OpenSSL **4.1.1**（`no-quic no-cms no-siv no-shared no-tests`），设置
  `BOREAS_OPENSSL_BIN`/`BOREAS_REQUIRE_TLS_TESTS=1`（`rust-tls.yml:109-168`）。
- `[事实]` 它已经跑 `cargo test --locked -p boreas-crypto --features openssl-backend`
  （`rust-tls.yml:269`）和 `cargo test --locked -p boreas-tunnel --features openssl-inner-tls`
  （`rust-tls.yml:297`）；新增测试应挂在这两个 job 或同 job 的新 step，不能靠默认 workspace
  构建（默认 feature 为空，`boreas-crypto/Cargo.toml:11-20`）。
- `[事实]` 同一 workflow 还有 musl 静态构建、WSS/Netns/TUN 验收；新增 BID-1 测试若要
  “真实双节点”，应复用 `functional-netns` 而不是只做 loopback；但握手/负例可先在
  `openssl_mtls_handshake.rs` 做。
- `[事实]` `work/boreas-next` 的 push 不触发 `ci.yml`/`rust-tls.yml`；只有同仓库、非草稿、
  目标 `main` 的 PR 才按测试合并提交跑（`docs/engineering/boreas-next-validation.zh-CN.md:23-32`）。
  因此“本分支 push 后 CI 绿”不能作为本审查的证据；必须记录 PR/run ID/SHA。
- `[事实]` 本机是 Windows；没有本地 OpenSSL 4.1.1 + ML-DSA 的构建/握手证据。Windows
  平台没有绝对握手 deadline 的既有声明（会话契约 §16 D7）；BID-1 不得声称 Windows
  已验证。该 workflow 目前只给 Linux x86_64；aarch64/Windows/macOS 是 TO VERIFY/未覆盖。
- `[建议]` 新 job 的 artifact 至少包含：候选 SHA、OpenSSL 版本/构建配置、测试配置、
  正负例列表、握手 p50/p99/max、RSS/CPU、失败原因；`skipped`/取消/旧 run 不算通过。

---

## 7. 如果阻塞只是“落地未知”：要做的样机

以下样机只证明/否证具体未知，不直接开放 runtime。每个都要有正例+负例+日志。

| 样机 | 目的 | 通过条件 | 不通过说明什么 |
|---|---|---|---|
| P1 root-only 引导 | 只给 root pin + policy + endpoint，客户端验证 Core | root 证书作 anchor、root 签发的 IA 中间证书、IA 签发的叶链成立；IA SPKI 与 root 授权一致；目标 NodeIdentity/role/世代正确；无预置 IA 证书 | 若必须预置 IA 证书，则“只给 root/policy/endpoint”不成立；需要 root CA 证书 + root 重签 IA，或改引导格式 |
| P2 匿名服务器认证 | 无客户端证书完成 TLS，只开 PUBLIC/EVENT | 握手成功；无 `PeerIdentity`；ENROLL/ATTACH 等被 RST | 若必须客户端证书，G1/G2 未解决 |
| P3 enrollment | 服务端认证 + 邀请 secret + claim key PoP + exporter | 一次性成功；统一失败码；成功后关闭并重连；新连接走 C | 若无法证明 claim key 或不安全地接受自签证书，B 不能开放 |
| P4 exporter | 两端 exporter 相等并进 `session_id` | 正例相等；错 label/context 不等；无 hash/nonce 替代 | API 文档已查证；若 CI 编译或行为失败，BID-2 保持关闭，不得改用自造 KDF/FFI |
| P5 class 区分 | 无证书/可信证书/claim 证书三条路径 | 无证书不能开 ENROLL；可信证书不能走 B；claim 证书不能走 C；A→B 升级被拒 | 若无法区分，A/B 必须分 TLS context（ALPN/SNI），不能共用同一准入 |
| P6 0-RTT/票据 | 旧 ticket/early data 尝试 | 不恢复、不接受 early data；`resumed/zero_rtt` 均 false | 若 OpenSSL 仍发 ticket/接受 early data，需改配置或重审 |
| P7 目标重定向 | 同一网络另一个合法 Core 接管 locator | 目标不匹配即失败 | 若只验证“网络内任意 Core”，target binding 未成立，文档必须降级表述 |
| P8 Group | GroupCredential 证书/主体映射 | group 会话独立、不写 node_id；ACL 用 group 主体 | 若无 Group 对象/证书，Group 不能走同一 TLS 通道 |
| P9 性能 | Direct/WSS 对 BWG3 的握手/吞吐/RSS | 记录真实数字；不劣化到不可接受 | 不能拿默认窗口/loopback 当结论 |
| P10 WSS 双层 | 外层 WebPKI + 内层 TLS + 可选 E2E BWG3 | 外层不改变内层身份；exporter 来自内层 | 若误用外层 exporter/证书，必须拒绝 |

**建议顺序**：P1/P2 先做（决定 BID-1 是否成立）→ P4/P5（决定 BID-2 与 class 隔离）→
P3/P8（决定 enrollment/group 能否同通道）→ P7/P10（目标/外层）→ P9（性能）。

---

## 8. 开放决定（不得默认已定稿）

1. **class C 是否也迁到 TLS？** 若“是”，必须重写会话契约 §2.4 的 v3/v4 判别、
   P12/N1、首字节假设，并重跑全部 class C 正负例；若“否”，则是 BWG3 + TLS 两种内层，
   必须显式选择、禁止嗅探、禁止回退，不能称“一种”。
2. **root 的 X.509 证书是否新增？** 不新增就必须接受“客户端预置 IA 证书”或改引导格式；
   不能只用 root 公钥 + 标准 OpenSSL 链验证。
3. **目标 Core 的来源**：配置显式 `target-core`，还是 root/目录签名的 `CoreEndpointSet`？
   首次手工 Edge 只有 root/policy/endpoint 时，前者必须写进配置，后者必须先有签名集合。
4. **class 区分的不可伪造选择**：ALPN、独立 SNI，还是 claim 证书？无论哪种，A/B 不能
   原地升级，且不能让无证书连接先当 A 再开 ENROLL。
5. **Group 主体/证书**：新增 `GroupCredential` 证书与 `VerifiedGroupIdentity`，还是
   明确 Group 暂不走 TLS？不能用 node_id 代替 group。
6. **exporter API**：`openssl 0.10.82` 安全 API 是否可用；若只能 FFI，谁评审、如何测试。
7. **E2E BWG3 保留期**：BID-1 只改 hop；E2E 迁移另立条目。若要字面“一种”，必须重审 E2E。
8. **性能门槛**：以 P9 实测决定；不得为了过门槛放宽窗口/完整性/双向要求。

---

## 9. 最终建议

- **BID-1 不关闭。** 方向（一个固定 TLS 1.3 profile 作为 hop 内层）在密码学上可行，
  但当前 backend/配置/PKI 还缺 G1–G10；在 P1–P5 样机通过前，A/B 运行时保持关闭，
  class C 保持 BWG3（或另开迁移评审）。
- **BID-2 不关闭。** 本次只新增 test-only exporter seam；没有运行时 exporter 就没有合法
  `channel_binding`。不得用 hash/nonce/`transport_id` 代替。先做 S2+P4 的 CI 正反例，
  再谈 `AttachmentGrant`/`SessionBinding` 接通。
- **不允许的捷径**：明文应用通道、TOFU 未知 SPKI、WSS 外层证书当 Core 身份、自造
  KEX/KDF/AEAD、把签名当加密、扫描规避、为跑通关闭证书链/`CertificateVerify`/pin/
  目标/角色检查、保留 v3 回退。
- **可并行**：S1/S2/S3/S4/S5/S6/S7/S8 均可在 feature/配置层实现并单测；在 P1–P5 与
  真实 CI 证据齐备前，不得接 `boreas <config>`，不得把 `version = 4` 设为默认入口。

**一句话**：一个现有 OpenSSL TLS 1.3 **profile** 有潜力成为 Direct/WSS 共用的 hop 内层，
但“现有 backend 直接可用”不成立；先解决 root→IA 引导、可选客户端证书、目标绑定、
exporter 和 class/Group 主体，再用样机与 CI 证明。BID-1/BID-2 现在都应保持 open。
