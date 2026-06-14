# Lab eBPF Rootkit

Companion lab for the article: https://nobisd.fr/posts/dfir-ebpf-rootkit/
Educational DFIR lab showing how eBPF can support Linux observability, but also tamper with network telemetry from inside the kernel.
This repository demonstrates a `cgroup_skb` eBPF filter that drops IPv4 TCP/UDP traffic by destination port, direction, and drop percentage, then reports per-rule stats from a libbpf loader.

Run it only in isolated systems you own or are explicitly authorized to test.

## Contents
- `egress.bpf.c`: kernel-side ingress/egress packet filter.
- `loader.c`: libbpf loader, rule injection, cgroup attach, and stats client.
- `drop_rules.h`: shared rule and event structures.
- `Makefile`: Debian 12 build pipeline using clang, bpftool, and libbpf.

## Debian 12 Setup
```sh
sudo apt update
sudo apt install -y build-essential clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev
make
```

## Load The eBPF Program
```sh
sudo ./loader -v
sudo ./loader -r 4444:out:100 -v
sudo ./loader -f rules.conf -v
```
`loader.c` also includes a hardcoded example rule: drop outbound traffic to destination port `4444` at `100%`.

## Rule Format
```text
<ports> <direction> <drop%>
80,443 in 25%
50000 out 100
22 both 0
```
Directions are `in`, `out`, or `both`; French aliases `entrant` and `sortant` are accepted. Matching is done on the destination port.

## DFIR Angle
Inspect loaded BPF programs, maps, cgroup attachments, `/sys/fs/bpf`, lockdown mode, and telemetry gaps that look like healthy agents but missing remote events.
