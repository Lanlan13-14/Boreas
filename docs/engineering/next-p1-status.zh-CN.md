# Boreas Next P1 实现状态

基线：`4fdf164`。本文只记录已在代码和测试中核实的内容；未做的部分单独列出。

## 已实现

| 项目 | 说明 | 证据 |
|---|---|---|
| 多 Edge 并发 | 一个 Core、一张共享 TUN；数据面多线程，每线程一个 TUN 队列；地址池与撤销由主线程串行处理 | `multi_edge_shared_tun_and_peer_forwarding`、`two_sessions_stepped_by_one_thread_never_mix_packets` |
| Edge↔Edge 互通 | 经 Core 按精确目的地址转发；每会话绑定自身源地址，路由器再次核对 | 同上；`router_tests` |
| 多台静态 Edge | `--static-address` 签发；每台设备各自的许可与重放记录；重启、换网络、Core 重启后地址不变 | `static_edges_coexist_and_keep_their_address_across_reconnects` |
| 追加 Edge 免重启 | 签发时生成公开登记文件，`admit-edge` 验签后安装；一份登记只授予固定地址或租约之一 | `edge_admission::tests`、`static_request_without_a_core_assignment_is_refused_before_commit` |
| 接入互不影响 | TLS、HELLO、ATTACH、交接在有界工作线程；单台设备失败只断开自己的连接 | `flooding_or_frozen_edges_do_not_hold_up_others` |
| 极简 Edge 配置 | `bvc1:` 凭据，静态仅多一行 `address`；展开后走原有的全部结构与签名校验；输出不泄露凭据 | `credential_bundle::tests`、`operator_output_never_reveals_the_bundled_credential` |
| 业务面默认开启 | 端口列表为空即放行 overlay 成员间流量；overlay 路由来自根签名策略 | 上述 netns 测试使用无端口、无 `route-grant` 的配置 |
| 自动重连 | 到期、断线、Core 重启后完整重新认证；ATTACH 被拒绝仍为终止错误 | 上述 netns 测试 |
| 正常停止 | `SIGTERM`/`SIGINT` 先完成正在进行的持久化写入，再清理网络退出 | 上述 netns 测试均以 `SIGTERM` 重启 Core |

## 本次发现并修复的既有缺陷

第 1、2、5 项和第 6 项前半已用基线 release 程序实测复现；其余依据见各项说明。

1. Core 只能成功启动一次，之后每次都以 `local core identity does not match membership and endpoints` 退出。
2. 所有会话在 300 秒后结束，Edge 进程随之退出。
3. BUSINESS 通道在途窗口只有 4 KiB，吞吐上限为每个往返 4 KiB（代码常量；基线在 50 ms 往返下实测 0.4 Mbit/s，与此相符）。
4. 每个数据包都重新哈希约 2 KB 的公钥（相关代码与基线相同；在本分支修复前的构建上剖析，占 70% 以上 CPU）。
5. `issue-dynamic-edge` 签发的 Edge 无法接入 Core，只会不断重试。
6. Edge 每个会话只续租一次；允许重复续租后，epoch 达到 24 时租约确认编码错误（由本分支的测试触发，基线因只续租一次而未暴露）。

7. 静态 Edge 只能连接一次，之后包括它自己在内的静态接入都被拒绝。
8. 设备在接入中途断电（Core 已记录编号而 Edge 未记录），或丢失状态目录后，会永远被当作重放拒绝。已由测试复现并修复；Core 的重放规则未变。

## 实测性能

release 构建，单机 8 核，netns + veth，iperf3 单流；50 ms 往返由 `netem` 模拟。数值随机器与负载波动，不代表公网结果。

| 项目 | 基线 | 现在 | 规格参考 |
|---|---:|---:|---:|
| TCP，本地链路 | 1.3 Mbit/s | 1300–1500 Mbit/s | ≥ 500 |
| TCP，50 ms 往返 | 0.4 Mbit/s | 约 129 Mbit/s | 无 |
| UDP 往返延迟 p50 | 23.7 ms | 1.0–1.3 ms | 无 |
| Edge→Core→Edge TCP | 不支持 | 940–1060 Mbit/s（直连的 62–80%） | ≥ 70%，**不稳定达到** |
| UDP 1300 B @ 500 Mbit/s 丢包 | 未测 | 0 | ≤ 0.5% |
| 64 B 小包 | 未测 | 60k pps，0 丢包 | ≥ 50k |
| 满载时新 Edge 接入（debug 构建，4 次） | 未测 | 最慢 0.67 s | 无 |
| 设备接入中途卡死时，他人的最长中断 | 未测 | 40 ms（探测间隔 20 ms） | 无 |
| 空闲 CPU（Core + Edge） | 26% 单核 | 约 10% 单核 | 未测 50 会话 |

此前记录的 UDP 丢包 0.75–1.5% 有误：那是接收端 iperf3 自身的套接字缓冲区溢出，隧道两端网卡计数一致。

## 与规格书的差异

- `bvc1:` 原始上限为 96 KiB，而不是 22 KB：一台动态 Edge 的真实材料约 86 KB，仅必需的签名就超过 22 KB。
- 追加 Edge 采用管理员安装登记文件，不从 HELLO 读取证据，以保留“Edge 证据必须独立提供”的既有安全约束。
- 附着有效期由 300 秒改为最长 24 小时，仍受所有签名有效期限制。附着不能原地续期，过短会每 5 分钟更换地址并中断全部连接。Core 每 100 ms 检查撤销，与此值无关。

## 已知限制

- **断电可能使 Core 无法启动。** 检查点写入分两步，若进程恰在两步之间被强制终止，会留下临时文件，而存储层有意拒绝带有残留文件的状态（有专门测试）。正常停止已不受影响。release 构建随机强杀 68 次未复现，debug 构建在高负载下出现过 1 次。是否允许自动丢弃从未生效的临时文件，需要维护者决定。
- 动态 Edge 重连后地址可能改变；需要固定地址时使用静态 Edge。
- 仅动态 Core 能用 `issue-dynamic-edge` 签发（静态、动态 Edge 均可）；`provision-core` 自带的 Edge 仍是完整格式，可用 `minimize-edge` 转换。
- 多 Core 对账仍在主线程执行，可能延迟新接入。

## 尚未开始

- **P2**：邀请链接、`boreas enroll`、撤销命令与 Edge 端撤销通知和持久封禁。
- **P3**：共享组凭据、多 Core 故障切换、跨 Core 转发。
- **P4**：退役 v1–v3、迁移工具。
- **P5**：性能门禁与 `gates.json`（未改动），包括满载续租延迟分布、50 个空闲会话与长时间稳定性。
