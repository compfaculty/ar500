# E04 — Layer 4 and raw sockets (Linux)

## Status

**Deferred** after Phase 1 L7.

## Notes

- **Supported platform:** Linux only (`CAP_NET_RAW` or equivalent for raw sockets; lab VMs typically grant this deliberately).
- Amplification methods require reflector lists and are high-risk from a misuse perspective; gate behind explicit build features and PDR review.
- There is **no** Windows build path for this crate; any future raw-socket work targets the Linux API only.

## Planned building blocks

- `tokio::net::UdpSocket` / `TcpStream` for non-raw floods (already in tree).
- Optional crate split: `mhdos-l4` with `raw-l4` feature (`SOCK_RAW`, Linux-first).
