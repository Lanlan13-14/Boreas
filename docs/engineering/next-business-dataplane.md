# Next BUSINESS 数据面候选接口与未完成项

此提交只提供候选组件，不是可运行的 Next VPN，也不宣称完成安全验收。它没有修改 CLI、attachment/address/revocation 生命周期或 workflow。

## 已提供的组件

* `BusinessSession` 独占一个 `VerifiedHelloExchange`，串行驱动 mux，按流限额泵送 `BusinessPipe`；每路双向 32 KiB，最多 64 路，握手不超过 30 秒。会话终态和撤销时关闭所有管道，不复用旧密钥。
* `BusinessCrypto` 在独立 worker 上调用仓内真实 `PqWgConnector/Acceptor`，E2E 层、ML-DSA 签名、X25519+ML-KEM 和 AEAD；本地密钥及握手对端 SPKI 通过调用方提供的 `PeerIdentityExtractor` 与预期的 policy-bound 身份比对。PQ 协议在线上使用 SPKI 签名，不传 X.509 链；这不是证书链验证。
* `BusinessPackets` 把 IP 包编码为 2 字节长度加包体，复查 session fence、实时权限与 ACL；禁止 IPv6 和 IP 分片。所有待写状态有界。`BusinessTun` 是单 `PacketIo` 的公平多路包所有者，支持 Linux 非阻塞 TUN 和有限队列。接入者必须保证该 TUN 没有其他读取者，并在主循环持续调用 `BusinessSession::poll`、`BusinessTun::tick`。

## 生产接线的硬性依赖（当前未实现）

1. Next 的 v4 身份材料必须有真正的 E2E 端点信任验证器，以及能把已验证的 E2E SPKI、网络、角色、节点及代际绑定起来的 `PeerIdentityExtractor`。现有 `PkiIdentityExtractor` 基于 v3 `VerifiedNodeIdentity`；现有 v4 `VerifiedNamedPeer` 是 hop 身份，不能冒充任意 E2E 对端。不可把测试用 `Keys` 搬到生产。
2. 实现 `PacketAuthority`：使用当前可信时钟、签名访问权、已提交的 attachment、静态 permit/动态 lease 和当前撤销状态，严格绑定本次 session、双方加密身份及精确地址，并在每次调用对真实明文执行完整 ACL。当前仓库没有接入这些证据的生产实现；trait 返回 true 并不是验证。ACL、地址改变和撤销必须与包提交序列化，否则当前 trait 的布尔检查与实际写入之间仍有 TOCTOU 窗口，不能宣称严格逐包撤销。
3. 将 `BusinessSession` 与 attachment 流的 session 所有权交接打通：现有 `EdgeAttachSession`/`CoreAttachSession` 持有各自 `SessionIo`，没有转交已接入同一 transport 的公开 API。不得重新握手后假称保留先前 attachment；也不能在 CLI 从 HELLO 原始字段伪造 AdmissionGuard。
4. 配置独占 TUN、真实地址及 route，接线撤销事件、每次连接的单调时间基准，接入有界线程管理和自动重新认证、重新 attachment/address、重新 E2E 握手。此提交未实现自动重连或 CLI 接线。
5. 审核 `BusinessPipe` 关闭和握手超时的调度唤醒，验证无忙轮询、关闭与写部分帧时资源清理；真实多流运行时需对总资源预算进行统一 admission。不得将候选组件当作绕过完整授权的独立生产服务。

## 测试情况

遵照禁止本机编译、远程连接的要求，本次未执行 Cargo、测试或远程 CI。仅执行 `rustfmt --edition 2024`（语法解析/格式化）及 `git diff --check`；两者不验证类型或行为。

新增候选测试 `next_business_session::tests::real_pq_two_business_streams_packets_bad_identity_revocation_and_tun_boundary` 使用真实 loopback named mTLS 和真正 PQ E2E，在两个 BUSINESS 流握手，覆盖一个流上的双向 VirtualTun、错误预期身份、撤销及会话释放。测试尚未运行，不能宣称通过；其 `Keys`/`Allow` 仅为夹具，不验证生产证书身份、签名地址、ACL 或撤销持久化。待授权构建环境使用 Rust 1.100 和支持 ML-DSA/ML-KEM 的 OpenSSL 3.6+ 执行：

```sh
cargo test -p boreas-tunnel --features openssl-inner-tls next_business_session::tests::real_pq_two_business_streams_packets_bad_identity_revocation_and_tun_boundary -- --nocapture
cargo test -p boreas-tunnel --features openssl-inner-tls next_session_bridge::tests -- --nocapture
cargo test -p boreas-tunnel --features openssl-inner-tls
```

仍须补充真实 v4 签名访问、证书身份/地址、ACL 和撤销集成测试，Linux 真 TUN 边界、断线/重连、跨流饱和及慢消费者场景。未测试的候选代码不应合入生产发布。
