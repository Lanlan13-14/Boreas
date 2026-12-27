# Boreas Next P1 实现状态

基线：`4fdf164`。本文只记录已在代码和测试中核实的内容；未做的部分单独列出。

## 已实现

| 项目 | 说明 | 证据 |
|---|---|---|
| 多 Edge 并发 | 一个 Core、一张共享 TUN；握手在有界工作线程，数据面独立线程，地址池与撤销留在主线程 | `multi_edge_shared_tun_and_peer_forwarding` |
| Edge↔Edge 互通 | 经 Core 按精确目的地址转发；每会话绑定自身源地址，路由器再次核对 | 同上；`router_tests` |
| 追加 Edge 免重启 | `issue-dynamic-edge` 生成公开登记文件，`admit-edge` 验签后安装；登记的 Edge 只能取得动态租约，各自独立的重放计数 | `edge_admission::tests`、`admitted_edges_have_independent_attach_replay_counters`、`static_request_without_a_core_assignment_is_refused_before_commit` |
| 极简 Edge 配置 | `bvc1:` 凭据，展开后走原有的全部结构与签名校验 | `credential_bundle::tests` |
| 业务面默认开启 | 端口列表为空即放行 overlay 成员间流量；overlay 路由来自根签名策略 | 上述 netns 测试使用无端口、无 `route-grant` 的配置 |
| 自动重连 | 到期、断线、Core 重启后完整重新认证；ATTACH 被拒绝仍为终止错误 | 上述 netns 测试重启 Edge 与 Core |

## 本次发现并修复的既有缺陷

第 1、2、5 项和第 6 项前半已用基线 release 程序实测复现；其余依据见各项说明。

1. Core 只能成功启动一次，之后每次都以 `local core identity does not match membership and endpoints` 退出。
2. 所有会话在 300 秒后结束，Edge 进程随之退出。
3. BUSINESS 通道在途窗口只有 4 KiB，吞吐上限为每个往返 4 KiB（代码常量；基线在 50 ms 往返下实测 0.4 Mbit/s，与此相符）。
4. 每个数据包都重新哈希约 2 KB 的公钥（相关代码与基线相同；在本分支修复前的构建上剖析，占 70% 以上 CPU）。
5. `issue-dynamic-edge` 签发的 Edge 无法接入 Core，只会不断重试。
6. Edge 每个会话只续租一次；允许重复续租后，epoch 达到 24 时租约确认编码错误（由本分支的测试触发，基线因只续租一次而未暴露）。

## 实测性能

release 构建，单机 8 核，netns + veth，iperf3 单流 8 秒；50 ms 往返由 `netem` 模拟。数值随机器与负载波动，不代表公网结果。

| 项目 | 基线 | 现在 | 规格参考 |
|---|---:|---:|---:|
| TCP，本地链路 | 1.3 Mbit/s | 约 1300 Mbit/s | ≥ 500 |
| TCP，50 ms 往返 | 0.4 Mbit/s | 约 129 Mbit/s | 无 |
| UDP 往返延迟 p50 | 23.7 ms | 1.0–1.3 ms | 无 |
| Edge→Core→Edge TCP | 不支持 | 750–900 Mbit/s（直连的 58–69%） | ≥ 70%，**略低** |
| UDP 1300 B @ 500 Mbit/s 丢包 | 未测 | 0.75–1.5% | ≤ 0.5%，**未达到** |
| 64 B 小包 | 未测 | 60k pps，0 丢包 | ≥ 50k |
| 空闲 CPU（Core + Edge） | 26% 单核 | 约 9% 单核 | 未测 50 会话 |

中转受限于 Core 单个数据面线程同时解密和加密；多核扩展需要按会话分配工作线程。

## 与规格书的差异

- `bvc1:` 原始上限为 96 KiB，而不是 22 KB：一台动态 Edge 的真实材料约 86 KB，仅必需的签名就超过 22 KB。
- 追加 Edge 采用管理员安装登记文件，不从 HELLO 读取证据，以保留“Edge 证据必须独立提供”的既有安全约束。
- 附着有效期由 300 秒改为最长 24 小时，仍受所有签名有效期限制。附着不能原地续期，过短会每 5 分钟更换地址并中断全部连接。Core 每 100 ms 检查撤销，与此值无关。

## 尚未实现

- **P1**：多台静态 Edge 同时在线（F15，仍受单一静态许可记录限制）；`provision-core` 生成的 Edge 仍是完整格式，可用 `minimize-edge` 转换；重连后动态地址可能改变。
- **P2**：邀请链接、`boreas enroll`、撤销命令与 Edge 端撤销通知和持久封禁。
- **P3**：共享组凭据、多 Core 故障切换、跨 Core 转发。
- **P4**：退役 v1–v3、迁移工具。
- **P5**：性能门禁与 `gates.json`（未改动）。
- 单个慢速 ATTACH 或多 Core 对账会占用主线程；超过 1 秒时其他会话暂停转发（不会放行未检查的流量），随后恢复。
