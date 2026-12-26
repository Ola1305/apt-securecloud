# Disposable Linux VM Firewall Validation (`linux_validation/`)

This directory archives the **26 December 2026 follow-up Linux firewall validation** executed against frozen APT SecureCloud **`v1.1.1`** (commit `1e76ca03f44a00243f4e0d8d0ccf8339c29f9c30`) inside a disposable local VMware Workstation Kali GNU/Linux Rolling VM (`Linux kali 7.1.5+kali-amd64`, `iptables v1.8.13 (nf_tables)`, `iptables-restore v1.8.13 (nf_tables)`). The original thesis-era Linux run remains permanently classified as **Not independently verified – execution evidence unavailable** and is reported strictly separately from this new test.

## Isolation & Safety
- A clean powered-off VMware snapshot (`clean-pre-iptables-test`) was taken prior to execution and reverted immediately afterward.
- `run_linux_iptables_validation.sh` loads rules strictly inside temporary isolated Linux network namespaces (`apt_fw_sender` ↔ `apt_fw_target`), never modifying the host machine or VM primary NIC.

## Recorded Outcomes (`2026-12-26T03:24:52Z`)
1. **Track 1A — Syntax (`iptables-restore --test` across all 31 valid scenarios in `rules/*.rules`):** **30/31 passed (96.8%; exact 95% CI: 83.3–99.9%)** (`linux_syntax_validation_20261226T032452Z.csv`). `EDGE-07` failed (`rc = 2`: `host/network '2001:db8::' not found Error occurred at line: 16`) because `IptablesGenerator` emitted IPv6 CIDR `2001:db8::/32` into an IPv4 `iptables-restore` table rather than `ip6tables-restore`.
2. **Track 1B — Live Kernel Packet Probes (4 IPv4 scenarios: `NET-01`, `IAM-01`, `DAT-01`, `DAT-02`):** **10/10 matched (100.0%; exact 95% CI: 69.2–100.0%)** (`linux_packet_probe_20261226T032452Z.csv`) — **4/4 `ACCEPT`** (`39.8–100.0%`) and **6/6 `DROP`** (`54.1–100.0%`).
