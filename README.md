# eriw

**See what the network on this machine is doing, and what is wrong with it.**

[![CI](https://github.com/justinmaks/eriw/actions/workflows/ci.yml/badge.svg)](https://github.com/justinmaks/eriw/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/justinmaks/eriw)](https://github.com/justinmaks/eriw/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

eriw is a terminal tool for SREs, DevOps and application engineers. Run it on a laptop, server, VM, EC2 instance,
Kubernetes node or inside a pod. It is one static binary with no dependencies, and it never changes anything on the
machine.

![eriw replaying an incident on a Kubernetes node](docs/img/demo.gif)

*A recorded incident, replayed. One pod is losing packets and another is calling a database that does not answer.
eriw names both.*

## What it answers

- **Is it the network?** 28 checks run every second over the last minute: retransmissions, full accept queues,
  conntrack exhaustion, ephemeral ports, CLOSE_WAIT leaks, unanswered connects, DNS failures, AWS throttling and more.
  Each shows its evidence, what it means and what to do next.
- **Whose traffic is it?** Every socket is tied to its process, container and pod, across network namespaces and
  through Kubernetes service NAT.
- **What is coming in and going out, and on which ports?** Live, per port, per program and per remote.
- **What happened a minute ago?** Press `←` to rewind up to ten minutes. Record a session and replay it on another machine.
- **Does it work from that pod?** Run DNS, TCP, TLS, HTTP, trace and MTU tests from inside any pod on the node, even if
  its image has no shell.

## Install

Linux and macOS, amd64 and arm64:

```sh
curl -fsSL https://raw.githubusercontent.com/justinmaks/eriw/main/install.sh | sh
```

The [script](install.sh) verifies the SHA-256 checksum, never calls `sudo`, and installs to `/usr/local/bin` if it can
write there and to `~/.local/bin` if not. Set `ERIW_VERSION` or `ERIW_INSTALL_DIR` to change that.

Or download an archive, `.deb`, `.rpm` or `.apk` from [releases](https://github.com/justinmaks/eriw/releases), or build
it with Go 1.27 or newer:

```sh
go install github.com/justinmaks/eriw/cmd/eriw@latest
```

## Use

```sh
eriw                          # this machine, with what your user may see
sudo eriw                     # every process, container and pod
sudo eriw --capture           # also decode packets: DNS, TLS and HTTP
eriw --record incident.eriw   # save the session
eriw replay incident.eriw     # open it anywhere
eriw pcap trace.pcap          # analyse a pcap or pcapng file on the same screens
```

If `sudo` cannot find it, use the full path that the installer printed.

### Kubernetes

On a node, with every pod visible:

```sh
kubectl debug node/NODE -it --profile=sysadmin --image=alpine -- sh
wget -qO- https://raw.githubusercontent.com/justinmaks/eriw/main/install.sh | sh
eriw --capture
```

Next to one pod, without restarting it:

```sh
kubectl debug POD -it --profile=netadmin --image=alpine -- sh
```

Delete the node debug pod when you are done; `kubectl debug` leaves it behind.

### Docker

```sh
docker run --rm -it --privileged --pid=host --network=host -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(command -v eriw):/eriw:ro" alpine /eriw
```

or simply `sudo eriw` on the host.

## Screens

| Key | Screen | Shows |
|---|---|---|
| `1` | Overview | Traffic, health, busiest programs and remotes, live flow |
| `2` | Diagnose | Every check with evidence and next steps |
| `3` | Connections | Every socket: program, rates, round trip, retransmissions, queues, NAT; `enter` for TCP internals |
| `4` | Ports | Ports served here, who can reach them and how full their backlog is; ports this machine calls |
| `5` | Flow | Traffic moving between programs and remotes |
| `6` | Interfaces | Rates, errors, drops, limits; routes, neighbours and resolvers with `v` |
| `7` | Kernel | Counters with their meaning, round-trip heatmap, limits and sysctls |
| `8` | Workloads | Traffic, retransmissions and drops per pod, container and namespace |
| `9` | Packets | Packets, DNS, TLS and HTTP; `w` writes a pcap |
| `0` | Tools | Check target, monitor, trace, path MTU, DNS, TCP, TLS, HTTP, port check, LAN discovery, route lookup |

`/` filters, `s` sorts, `space` pauses, `←` `→` move through time, `R` records, `?` lists every key.

| | |
|---|---|
| ![Diagnose](docs/img/diagnose.png) | ![Flow](docs/img/flow.png) |
| ![Ports](docs/img/ports.png) | ![Kernel](docs/img/kernel.png) |

## What you need

| You have | You see |
|---|---|
| An ordinary user | Interfaces, all sockets with their TCP state, kernel counters, routes; names of your own processes |
| `docker` group | Also container names |
| root | Also every process, other namespaces, NAT, packet capture, and tools inside pods |

Whatever is missing is named on screen. A check that cannot run says so instead of reporting OK.

Linux gives the most detail. **On macOS** there are no conntrack, queue, namespace or per-socket kernel counters, so
fewer checks apply. It also hides its TCP and UDP counters from ordinary users: run `sudo eriw` there, or checks such as
retransmissions and failed connects will say that they could not run.

## Good to know

- **It is quiet.** eriw sends nothing unless you start a tool or press `D` for reverse DNS. Two exceptions: on EC2 it
  asks the local metadata service what instance this is, and `--k8s-api` asks the cluster API for names.
- **Recordings are sensitive.** They hold addresses, host, process and pod names, and captured DNS, TLS and HTTP host
  names and paths. They never hold payloads, headers or query strings. Pcap files do hold payloads. Both are readable
  only by you.
- **Very short connections** that open and close between two readings appear in totals and counters, but not in the
  connection list. Use `--capture` to see them.
- **Capture can fall behind** above roughly 100,000 packets per second. The number of missed packets is shown.
- **Cost:** about 0.1 s of work per reading at 40,000 sockets. eriw slows its own polling rather than use more than a
  fifth of one CPU for it.

## Compared with

[RustNet](https://github.com/domcyrus/rustnet), [bandwhich](https://github.com/imsnif/bandwhich) and
[Sniffnet](https://github.com/GyulyVGC/sniffnet) show live traffic well. eriw's focus is the next question: what is
wrong, in which pod, and what to check next. For full protocol analysis use Wireshark; `w` writes the pcap for it.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [design](docs/SPEC.md). Report vulnerabilities as described in
[SECURITY.md](SECURITY.md).

[MIT](LICENSE)
