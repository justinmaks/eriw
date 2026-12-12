# eriw: spec

A terminal tool that shows the networking of the machine it runs on, and says what is wrong with it.
For SREs, DevOps and application engineers on VMs, EC2 instances, Kubernetes nodes, pods, Docker hosts and macOS laptops.

## Why another one

RustNet, NetWatch, bandwhich and Sniffnet show live traffic. During an incident the harder questions are
"is it the network?", "whose traffic is it?" and "what do I check next?". eriw is built around those:

1. **Diagnose.** Every second, named checks run over the last minute of data. Each one reports a problem with
   evidence and a next command, reports OK, or says why it could not run.
2. **Attribute.** Every socket is tied to a process, container or pod, including sockets in other network namespaces.
3. **Rewind.** The last 10 minutes are always scrubbable, and a session can be recorded and replayed elsewhere.
4. **Test from the right place.** Active tools can run from inside a chosen pod's network namespace.

It is also a general network analysis tool, for targets and captures that have nothing to do with this machine:

- **Check a target.** Give it a host or URL; it walks DNS, route, gateway, ping, TCP, TLS, HTTP and path MTU, and
  names the first step that breaks.
- **Monitor** latency and loss to several targets side by side.
- **Look around.** Port check for one host; discovery of hosts on a directly connected subnet.
- **Open a pcap.** `eriw pcap FILE` rebuilds a timeline from a capture taken anywhere and shows it on the same screens.

## Principles

- **Read-only.** eriw never changes sysctls, firewall rules, routes or sockets.
- **Degrade, never fail.** Without root you get less, and the UI says what is missing and why.
- **Cheap.** Collection time is shown on screen; the interval backs off when collection gets expensive.
- **Quiet.** No outbound traffic unless you run a tool. Exceptions: the EC2 metadata service (only when DMI says
  it is EC2) and, with `--k8s-api`, the cluster API.
- **One static binary**, no CGO.

## Stack

| Concern | Choice | Reason |
|---|---|---|
| Language | Go | Static binary, easy cross-compile, native to the Kubernetes ecosystem |
| TUI | Bubble Tea v2 | Diffing renderer, which keeps animation cheap over SSH |
| Linux data | netlink, sock_diag, `/proc`, `/sys`, ethtool ioctl | No packet capture needed for per-connection bytes, RTT or retransmits |
| Capture | AF_PACKET (Linux), BPF device (macOS) | No libpcap |
| macOS data | `netstat`, `nettop` and other system commands | No CGO or private frameworks |

eBPF is deliberately not in v1: it would add exact drop reasons and very short-lived connections, at the cost of
newer kernels and privileges that pods often lack.

## Screens

| Key | Screen | Answers |
|---|---|---|
| 1 | Overview | Is anything wrong? Who is using the bandwidth? |
| 2 | Diagnose | What is wrong, what is the evidence, what next? |
| 3 | Connections | Which socket is slow, stuck or retransmitting, and why? |
| 4 | Ports | What is coming in and going out, on which ports, and who can reach them? |
| 5 | Flow | What is moving between which process and which remote, right now? |
| 6 | Interfaces | Is a NIC saturated, erroring or throttled by AWS? Routes, neighbours, resolvers |
| 7 | Kernel | TCP/UDP/IP counters, conntrack, softnet, RTT heatmap, sysctls |
| 8 | Workloads | Which pod/container/namespace is responsible? |
| 9 | Packets | Live packets, DNS, TLS SNI, HTTP; write a pcap |
| 0 | Tools | check target, ping/monitor, trace, MTU, DNS, TCP, TLS, HTTP, ports, LAN discovery, route lookup |

## Checks

TCP retransmits; listen queue overflow; SYN cookies; conntrack usage; conntrack drops; ephemeral port use per
destination; CLOSE_WAIT leaks; unanswered connects; failed connects; stuck send queues; unread receive queues; TIME_WAIT volume;
TCP memory; UDP buffer errors; interface errors; interface drops; link saturation; softnet backlog; path MTU;
fragmentation failures; neighbour table; default gateway; resolvers; DNS failures and latency (capture);
process file-descriptor limits; IP forwarding on Kubernetes nodes; loopback-only listeners in containers;
ENA allowances.

The kernel counts TCP and UDP events per network namespace, so the counter-based checks look at every pod and container
as well as the host. Ratios are judged per namespace: added up, busy healthy pods would hide a small broken one.

Thresholds live beside each check in `internal/diagnose/checks.go`.

## Architecture

```
collect (linux | darwin) ─┐
capture (opt-in)         ─┼─▶ model.Snapshot ─▶ timeline ─▶ ui
record / pcap reader     ─┘          │              └─▶ diagnose (pure functions over a window)
                                     └─▶ record writer (gzip JSON lines)
```

Everything on screen derives from a list of snapshots plus a cursor. That is why pause, rewind and replay work on
every screen, and why checks can be tested without a network.

## Privileges

| You have | You get |
|---|---|
| Nothing | Interfaces, all sockets in this namespace with TCP internals, kernel counters, routes, your own processes |
| root | All process names, other network namespaces, NAT translation, capture, tools inside pod namespaces |
| `docker` group | Container names for IPs |

## Privacy

Recordings hold addresses, host, process and container names, and captured DNS/SNI/HTTP metadata. They never hold
payloads, command lines, HTTP query strings or headers other than Host. Files are created with mode 0600. Pcap
files do contain payloads.

## Planned

- [ ] Homebrew tap (`brew install justinmaks/tap/eriw`). Needs a `justinmaks/homebrew-tap` repository, a Homebrew section
  in `.goreleaser.yaml`, and a token for the release workflow that can write to the tap and nothing else.

## Not in v1

eBPF, a non-interactive `doctor` command, a Prometheus endpoint, GeoIP, Windows.
