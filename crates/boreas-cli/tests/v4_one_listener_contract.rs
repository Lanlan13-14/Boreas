//! Contract text for proposal §2.2 / §4.1 / §18.
//!
//! The behavioural checks live next to the code they lock:
//! `run::tests::same_socket_never_shares_a_transport` compares the runtime
//! gate with `schema::bind_conflict` (IPv4-mapped, IPv6 wildcard, and
//! `::ffff:0.0.0.0`), and `a_busy_listener_cannot_hide_the_other_socket`
//! accepts on the quiet listener while the other still has a backlog.
//! This file only pins the operator-facing wording. It does not start a node
//! and does not claim a data-plane acceptance: production Core startup still
//! fail-closes until a real revocation owner and packet authority are bound.
//! The legacy `daemon serve|connect` path remains the only live two-process
//! E2E until that owner exists, so this test does not delete it. The file
//! name is historical; the product admits one or two sockets.

#[test]
fn contract_records_one_transport_per_socket_and_full_service() {
    let contract = include_str!("../../../docs/config-v4-contract.zh-CN.md");
    assert!(
        contract.contains("每个 socket 只承担一种传输"),
        "one transport per socket"
    );
    assert!(
        contract.contains("禁止在同一 TCP 端口嗅探"),
        "no mixed sniff on one port"
    );
    assert!(
        contract.contains("任一已启用入口都必须承载全部 stream class"),
        "either entry carries every class"
    );
    assert!(
        contract.contains("运行时 `gate` 接受 1 或 2 个 listener"),
        "the gate admits one or two listeners"
    );
    assert!(
        contract.contains("生产 ATTACH→BUSINESS 仍因缺少双边撤销对账与 PacketAuthority 而 fail-closed"),
        "production Core remains honestly fail-closed"
    );
}

#[test]
fn runtime_gate_names_the_one_socket_refusal() {
    let run = include_str!("../src/config/v4/run.rs");
    assert!(
        run.contains("E_RUNTIME_LISTENER_TRANSPORT"),
        "same-socket Direct+WSS must be a distinct runtime refusal"
    );
    assert!(
        run.contains("a Core listener set must be one or two sockets"),
        "the old exactly-one-listener gate must not remain"
    );
    assert!(
        !run.contains("exactly one Core listener is supported"),
        "stale single-listener message would hide the proposal's two-entry shape"
    );
}
