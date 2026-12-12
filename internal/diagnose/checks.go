package diagnose

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/justinmaks/eriw/internal/model"
)

var checks = []check{
	{"gateway", "Default gateway", gateway},
	{"retrans", "TCP retransmissions", retrans},
	{"listen", "Listen queues", listenQueue},
	{"conntrack", "Connection tracking table", conntrack},
	{"ctdrop", "Connection tracking drops", conntrackDrops},
	{"ports", "Ephemeral ports", ephemeral},
	{"synsent", "Unanswered connects", synSent},
	{"refused", "Failed connects", refused},
	{"closewait", "CLOSE_WAIT leaks", closeWait},
	{"sendq", "Stuck senders", sendQueue},
	{"recvq", "Slow readers", recvQueue},
	{"dns", "DNS answers", dnsCheck},
	{"resolver", "Resolvers", resolvers},
	{"ena", "EC2 network allowances", ena},
	{"iferr", "Interface errors", ifErrors},
	{"ifdrop", "Interface drops", ifDrops},
	{"saturation", "Link saturation", saturation},
	{"softnet", "Kernel packet backlog", softnet},
	{"udp", "UDP buffers", udpBuffers},
	{"pmtu", "Path MTU", pathMTU},
	{"frag", "Fragmentation", fragmentation},
	{"timewait", "TIME_WAIT", timeWait},
	{"tcpmem", "TCP memory", tcpMemory},
	{"neigh", "Neighbour table", neighbours},
	{"fds", "File descriptors", fileDescriptors},
	{"forward", "IP forwarding", forwarding},
	{"loopback", "Loopback-only listeners", loopbackListeners},
	{"syncookies", "SYN cookies", synCookies},
}

func pct(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return 100 * a / b
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func sysctlInt(s *model.Snapshot, k string) float64 {
	v, _ := strconv.ParseFloat(s.Kernel.Sysctl[k], 64)
	return v
}

// top lists the largest groups as evidence lines.
func top(m map[string]int, n int, format string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	var out []string
	for i, k := range keys {
		if i == n {
			out = append(out, fmt.Sprintf("and %d more", len(keys)-n))
			break
		}
		out = append(out, fmt.Sprintf(format, m[k], k))
	}
	return out
}

func retrans(w Window) Result {
	if !w.has("TcpOutSegs") {
		return skip("no TCP counters on this system")
	}
	who, re, out := w.worst(w.resent(), "TcpOutSegs")
	p := min(100, pct(re, out))
	sum := fmt.Sprintf("%.2f%% of segments resent%s (%.0f of %.0f in %.0fs)", p, in(who), re, out, w.secs())
	if re < 10 || p < 1 {
		return ok(sum)
	}
	r := Result{Status: Warn, Summary: sum,
		Why:  "Packets are being lost or delayed past the retransmission timer. Each loss stalls that connection by at least one round trip, so users see latency spikes rather than errors.",
		Next: []string{"If one remote dominates, the problem is on that path; if all do, suspect this machine's NIC, its limits or its first hop.", "Run a trace to the worst remote from Tools (0).", "$ ss -tino state established"}}
	if p >= 5 {
		r.Status = Crit
	}
	by := map[string]int{}
	for _, s := range w.Past {
		for i := range s.Conns {
			if c := &s.Conns[i]; c.RetransNew > 0 && c.State != "SYN_SENT" {
				by[w.peer(c)+"  from "+c.Owner()] += int(c.RetransNew)
			}
		}
	}
	r.Evidence = append(top(by, 6, "%5d resent to %s"), w.blame("resent", w.resent())...)
	return r
}

func listenQueue(w Window) Result {
	if !w.live() || !w.has("TcpExtListenOverflows") {
		return skip("no listen-queue counters on this system")
	}
	over, drops := w.total("TcpExtListenOverflows"), w.total("TcpExtListenDrops")
	var full []string
	for i := range w.Cur.Conns {
		c := &w.Cur.Conns[i]
		if c.Proto == "tcp" && c.State == "LISTEN" && c.SendQ > 0 && float64(c.RecvQ) >= 0.8*float64(c.SendQ) {
			full = append(full, fmt.Sprintf("%s  %s  %d of %d waiting to be accepted", c.Local, c.Owner(), c.RecvQ, c.SendQ))
		}
	}
	if over+drops < 1 && len(full) == 0 {
		return ok("no new connections dropped")
	}
	r := Result{Status: Warn, Evidence: full,
		Summary: fmt.Sprintf("%.0f incoming connections dropped in %.0fs", max(over, drops), w.secs()),
		Why:     "The application is not calling accept() fast enough, so finished handshakes pile up and new clients are dropped. Clients see connect timeouts and exact 1s, 3s or 7s delays.",
		Next:    []string{"Check whether the process is CPU-starved or out of worker threads.", "A bigger backlog only buys time. It needs both listen(backlog) and net.core.somaxconn raised.", "$ ss -ltn", "$ sysctl net.core.somaxconn"}}
	if over+drops < 1 {
		r.Summary = count(len(full), "listen queue", "listen queues") + " nearly full"
	} else {
		r.Status = Crit
	}
	r.Evidence = append(r.Evidence, w.blame("dropped", w.count("TcpExtListenOverflows"), w.count("TcpExtListenDrops"))...)
	if v := w.Cur.Kernel.Sysctl["net.core.somaxconn"]; v != "" {
		r.Evidence = append(r.Evidence, "net.core.somaxconn = "+v)
	}
	return r
}

func conntrack(w Window) Result {
	k := w.Cur.Kernel
	if k.ConntrackMax == 0 {
		return skip("connection tracking is not in use, or not visible here")
	}
	p := pct(float64(k.ConntrackCount), float64(k.ConntrackMax))
	sum := fmt.Sprintf("%.0f%% full (%d of %d)", p, k.ConntrackCount, k.ConntrackMax)
	if p < 75 {
		return ok(sum)
	}
	r := Result{Status: Warn, Summary: sum,
		Why:  "When this table fills, the kernel silently drops every new connection. Existing ones keep working, so it looks like random timeouts.",
		Next: []string{"Find who opens the connections (Workloads, 8). Short-lived connections without keep-alive and DNS over UDP are the usual causes.", "$ conntrack -S", "$ sysctl net.netfilter.nf_conntrack_max", "$ dmesg | grep conntrack"}}
	if p >= 90 {
		r.Status = Crit
	}
	by := map[string]int{}
	for i := range w.Cur.Conns {
		by[w.Cur.Conns[i].Owner()]++
	}
	r.Evidence = top(by, 5, "%5d sockets held by %s")
	return r
}

func conntrackDrops(w Window) Result {
	if w.Cur.Kernel.ConntrackMax == 0 {
		return skip("connection tracking is not in use, or not visible here")
	}
	rate := w.avg(func(s *model.Snapshot) float64 { return s.Kernel.ConntrackDropRate })
	if rate*w.secs() < 1 {
		return ok("no packets dropped by connection tracking")
	}
	return Result{Status: Warn, Summary: fmt.Sprintf("%.1f packets/s dropped by connection tracking", rate),
		Why:  "Packets are dropped because the table is full or two packets raced to create the same entry. In Kubernetes, the race typically hits parallel A and AAAA lookups and shows up as DNS taking exactly 5 seconds.",
		Next: []string{"insert_failed points to the race, drop and early_drop to a full table.", "For the DNS race, use NodeLocal DNSCache or the single-request-reopen resolver option.", "$ conntrack -S"}}
}

func ephemeral(w Window) Result {
	f := strings.Fields(w.Cur.Kernel.Sysctl["net.ipv4.ip_local_port_range"])
	if len(f) != 2 {
		return skip("local port range is not readable")
	}
	lo, _ := strconv.Atoi(f[0])
	hi, _ := strconv.Atoi(f[1])
	size := hi - lo + 1
	if size <= 0 {
		return skip("local port range is not readable")
	}
	// A local port can be reused across destinations, so the limit applies per
	// source address, destination address and destination port.
	by := map[string]int{}
	worst, worstKey := 0, ""
	for i := range w.Cur.Conns {
		c := &w.Cur.Conns[i]
		p := int(c.Local.Port())
		if c.Proto != "tcp" || c.State == "LISTEN" || c.Inbound || p < lo || p > hi {
			continue
		}
		k := c.Local.Addr().String() + " → " + c.Remote.String()
		if c.NS != "" {
			k = c.Workload + "  " + k
		}
		by[k]++
		if by[k] > worst {
			worst, worstKey = by[k], k
		}
	}
	p := pct(float64(worst), float64(size))
	if p < 50 {
		if worst == 0 {
			return ok(fmt.Sprintf("%d ports available per destination", size))
		}
		return ok(fmt.Sprintf("busiest destination uses %d of %d ports", worst, size))
	}
	r := Result{Status: Warn, Summary: fmt.Sprintf("%.0f%% of ports to one destination in use (%d of %d)", p, worst, size),
		Evidence: append([]string{worstKey}, top(by, 4, "%5d  %s")...),
		Why:      "Once every local port to a destination is taken, new connects fail with \"cannot assign requested address\". Closed connections hold their port for 60 seconds in TIME_WAIT.",
		Next:     []string{"Reuse connections: enable keep-alive or a connection pool in the client.", "If that is not possible, widen the range or enable net.ipv4.tcp_tw_reuse.", "$ sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse"}}
	if p >= 85 {
		r.Status = Crit
	}
	return r
}

func synSent(w Window) Result {
	// Follow each attempt through the last 15 seconds rather than looking at what
	// is stuck right now: a client that gives up after a second or two and tries
	// again would otherwise never be noticed, or come and go between readings.
	const recent = 15
	type attempt struct {
		first, last time.Time
		to          string
	}
	tries := map[model.Key]attempt{}
	for _, s := range w.Past {
		if w.Cur.Time.Sub(s.Time).Seconds() > recent {
			continue
		}
		for i := range s.Conns {
			c := &s.Conns[i]
			k := c.Key()
			if c.State != "SYN_SENT" {
				delete(tries, k) // answered after all
				continue
			}
			t := tries[k]
			if t.first.IsZero() {
				t.first = s.Time
			}
			t.last, t.to = s.Time, c.Remote.String()+"  from "+c.Owner()
			tries[k] = t
		}
	}
	by := map[string]int{}
	n, longest := 0, 0.0
	for _, t := range tries {
		if d := t.last.Sub(t.first).Seconds(); d >= 0.8 {
			n++
			by[t.to]++
			longest = max(longest, d)
		}
	}
	// One attempt lasting a second is a single lost packet.
	if n == 0 || n == 1 && longest < 3 {
		return ok("every outgoing connection is being answered")
	}
	r := Result{Status: Warn, Summary: count(n, "connection attempt", "connection attempts") + " getting no answer", Evidence: top(by, 6, "%5d to %s"),
		Why:  "The remote sends neither an accept nor a refusal. That is the signature of a firewall, security group or network policy dropping packets, a wrong route, or a host that is down. A closed port would be refused at once.",
		Next: []string{"Run Check target (Tools, 0) against the address to see which step fails.", "Check security groups, network ACLs and NetworkPolicy in both directions."}}
	if n >= 20 {
		r.Status = Crit
	}
	return r
}

func refused(w Window) Result {
	if !w.live() || !w.has("TcpAttemptFails") {
		return skip("no connect-failure counter on this system")
	}
	who, fails, opens := w.worst(w.count("TcpAttemptFails"), "TcpActiveOpens", "TcpPassiveOpens")
	sum := fmt.Sprintf("%.0f failed of %.0f attempted%s in %.0fs", fails, opens, in(who), w.secs())
	if fails < 10 || pct(fails, opens) < 10 {
		return ok(sum)
	}
	return Result{Status: Warn, Summary: sum, Evidence: w.blame("failed", w.count("TcpAttemptFails")),
		Why:  "Connections are being refused: the address is reachable but nothing listens on that port, or a firewall actively rejects. A service that is down or restarting, or a wrong port, is the usual cause.",
		Next: []string{"Start a capture (Packets, 9) and filter for RST to see which address refuses.", "$ nstat -az TcpAttemptFails TcpOutRsts"}}
}

func closeWait(w Window) Result {
	by := map[string]int{}
	worst := 0
	for i := range w.Cur.Conns {
		if c := &w.Cur.Conns[i]; c.State == "CLOSE_WAIT" {
			k := c.Owner()
			if c.PID > 0 {
				k += fmt.Sprintf(" (pid %d)", c.PID)
			}
			by[k]++
			worst = max(worst, by[k])
		}
	}
	if worst < 20 {
		return ok(fmt.Sprintf("%d sockets waiting for their application to close", w.Cur.States["CLOSE_WAIT"]))
	}
	r := Result{Status: Warn, Summary: fmt.Sprintf("%d sockets never closed by their application", w.Cur.States["CLOSE_WAIT"]), Evidence: top(by, 5, "%5d held by %s"),
		Why:  "The remote side hung up, but the local application has not called close(). The kernel never cleans these up. This is an application bug, typically a response body or pooled connection that is not closed, and it ends in \"too many open files\".",
		Next: []string{"Look for unclosed responses or connections in the named process. No network or sysctl change fixes this.", "$ ss -tnp state close-wait"}}
	if worst >= 500 {
		r.Status = Crit
	}
	return r
}

// persistent finds connections for which f holds in every one of the last 5 snapshots.
func persistent(w Window, f func(*model.Conn) bool) []*model.Conn {
	if len(w.Past) < 5 {
		return nil
	}
	count := map[model.Key]int{}
	recent := w.Past[len(w.Past)-5:]
	for _, s := range recent[:4] {
		for i := range s.Conns {
			if f(&s.Conns[i]) {
				count[s.Conns[i].Key()]++
			}
		}
	}
	var out []*model.Conn
	for i := range w.Cur.Conns {
		if c := &w.Cur.Conns[i]; f(c) && count[c.Key()] == 4 {
			out = append(out, c)
		}
	}
	return out
}

func sendQueue(w Window) Result {
	if !w.live() {
		return skip("queue sizes are not in a packet capture")
	}
	stuck := persistent(w, func(c *model.Conn) bool {
		return c.Proto == "tcp" && c.State == "ESTABLISHED" && c.SendQ > 16<<10 && c.TxRate < 1024
	})
	if len(stuck) == 0 {
		return ok("no connection has unsent data piling up")
	}
	r := Result{Status: Warn, Summary: count(len(stuck), "connection cannot", "connections cannot") + " deliver queued data",
		Why:  "This machine has data to send but the remote is not taking it: the peer's application stopped reading, or the peer vanished without closing.",
		Next: []string{"Open the connection in Connections (3). A high receive-window-limited share means the peer is slow; retransmits mean the path is broken."}}
	for i, c := range stuck {
		if i == 6 {
			break
		}
		r.Evidence = append(r.Evidence, fmt.Sprintf("%s  %s  %d KB waiting", c.Remote, c.Owner(), c.SendQ>>10))
	}
	return r
}

func recvQueue(w Window) Result {
	if !w.live() {
		return skip("queue sizes are not in a packet capture")
	}
	slow := persistent(w, func(c *model.Conn) bool { return c.State != "LISTEN" && c.RecvQ > 64<<10 })
	if len(slow) == 0 {
		return ok("applications are keeping up with incoming data")
	}
	r := Result{Status: Warn, Summary: count(len(slow), "socket has", "sockets have") + " unread data piling up",
		Why:  "Data has arrived but the local application is not reading it. The network is fine; the process is blocked, overloaded or deadlocked.",
		Next: []string{"Look at CPU, garbage collection and locks in the named process."}}
	for i, c := range slow {
		if i == 6 {
			break
		}
		r.Evidence = append(r.Evidence, fmt.Sprintf("%s  port %d  %d KB unread", c.Owner(), c.Local.Port(), c.RecvQ>>10))
	}
	return r
}

func dnsCheck(w Window) Result {
	var n, timeouts, servfail, nx, slow int
	var ms float64
	names, bad := map[string]int{}, map[string]int{}
	on := false
	for _, s := range w.Past {
		on = on || s.Capture.On
		for _, e := range s.Capture.DNS {
			n++
			switch e.RCode {
			case "TIMEOUT":
				timeouts++
				bad["no answer from "+e.Server+" for "+e.Name]++
				continue
			case "SERVFAIL", "REFUSED":
				servfail++
				bad[e.RCode+" from "+e.Server+" for "+e.Name]++
			case "NXDOMAIN":
				nx++
				names[e.Name]++
			}
			ms += e.MS
			if e.MS > 500 {
				slow++
			}
		}
	}
	if !on {
		return skip("start a capture on Packets (9) to watch DNS")
	}
	if n == 0 {
		return ok("no DNS traffic seen yet")
	}
	avg := 0.0
	if n > timeouts {
		avg = ms / float64(n-timeouts)
	}
	sum := fmt.Sprintf("%d lookups, %.0f ms average", n, avg)
	switch {
	case timeouts+servfail > 0 && pct(float64(timeouts+servfail), float64(n)) >= 2:
		r := Result{Status: Warn, Summary: fmt.Sprintf("%d of %d lookups failed (%d timeouts)", timeouts+servfail, n, timeouts), Evidence: top(bad, 6, "%4d × %s"),
			Why:  "Every failed lookup delays the request behind it, usually by 5 seconds, before anything reaches the real destination.",
			Next: []string{"Run DNS from Tools (0) to time each resolver separately.", "In Kubernetes, check that the CoreDNS pods are running and not CPU-throttled."}}
		if pct(float64(timeouts+servfail), float64(n)) >= 20 {
			r.Status = Crit
		}
		return r
	case slow > 0 && pct(float64(slow), float64(n)) >= 5:
		return Result{Status: Warn, Summary: fmt.Sprintf("%d of %d lookups took over 500 ms", slow, n),
			Why: "Slow DNS adds directly to the first request on every new connection.", Next: []string{"Run DNS from Tools (0) to find the slow resolver."}}
	case n >= 20 && pct(float64(nx), float64(n)) >= 50:
		r := Result{Status: Info, Summary: fmt.Sprintf("%.0f%% of lookups are for names that do not exist", pct(float64(nx), float64(n))), Evidence: top(names, 6, "%4d × %s"),
			Why:  "Resolvers try each search domain before the real name. With the Kubernetes default of ndots:5, one external lookup becomes four or more, multiplying DNS load.",
			Next: []string{"End external names with a dot (\"api.example.com.\") or set ndots to 2 in the pod's dnsConfig."}}
		return r
	}
	return ok(sum)
}

func resolvers(w Window) Result {
	if w.Cur.Routing == nil {
		return skip("resolver configuration is not available")
	}
	r := w.Cur.Routing
	if len(r.Resolvers) == 0 {
		return Result{Status: Warn, Summary: "no resolver in /etc/resolv.conf", Why: "Programs fall back to asking 127.0.0.1, which usually fails. Every lookup by name will error.",
			Next: []string{"$ cat /etc/resolv.conf"}}
	}
	if len(r.Resolvers) > 3 {
		return Result{Status: Info, Summary: fmt.Sprintf("%d resolvers listed; glibc uses only the first 3", len(r.Resolvers)), Evidence: r.Resolvers,
			Why: "Entries after the third are ignored without a warning.", Next: []string{"$ cat /etc/resolv.conf"}}
	}
	return ok(strings.Join(r.Resolvers, ", "))
}

func ena(w Window) Result {
	what := map[string]string{"bw_in_allowance_exceeded": "inbound bandwidth", "bw_out_allowance_exceeded": "outbound bandwidth", "pps_allowance_exceeded": "packets per second",
		"conntrack_allowance_exceeded": "tracked connections", "linklocal_allowance_exceeded": "link-local services (DNS, metadata, NTP)"}
	found := false
	var ev []string
	for _, f := range w.Cur.Ifaces {
		if f.ENA == nil {
			continue
		}
		found = true
		for k, label := range what {
			n := w.avg(func(s *model.Snapshot) float64 {
				for _, g := range s.Ifaces {
					if g.Name == f.Name {
						return g.ENARate[k]
					}
				}
				return 0
			})
			if n*w.secs() >= 1 {
				ev = append(ev, fmt.Sprintf("%s: over the %s limit, %.1f packets/s held back", f.Name, label, n))
			}
		}
		if left, has := f.ENA["conntrack_allowance_available"]; has && left < 5000 {
			ev = append(ev, fmt.Sprintf("%s: room for only %d more tracked connections", f.Name, left))
		}
	}
	if !found {
		return skip("no ENA network adapter")
	}
	if len(ev) == 0 {
		return ok("within every instance limit")
	}
	sort.Strings(ev)
	return Result{Status: Crit, Summary: "AWS is throttling this instance", Evidence: ev,
		Why:  "EC2 queues or drops packets above the instance type's limits. Nothing in the operating system reports it, so it looks like unexplained loss.",
		Next: []string{"Use a larger or network-optimised (\"n\") instance type, or spread the load.", "For tracked connections, avoid security group rules that force tracking, or shorten idle timeouts.", "For link-local, cache DNS on the instance.", "$ ethtool -S <iface> | grep allowance"}}
}

func ifRate(w Window, f func(model.Iface) float64) map[string]float64 {
	out := map[string]float64{}
	for _, i := range w.Cur.Ifaces {
		out[i.Name] = w.avg(func(s *model.Snapshot) float64 {
			for _, g := range s.Ifaces {
				if g.Name == i.Name {
					return f(g)
				}
			}
			return 0
		})
	}
	return out
}

func ifErrors(w Window) Result {
	if !w.live() {
		return skip("interface counters are not in a packet capture")
	}
	var ev []string
	for n, r := range ifRate(w, func(i model.Iface) float64 { return i.ErrRate }) {
		if r*w.secs() >= 1 {
			ev = append(ev, fmt.Sprintf("%s: %.1f errors/s", n, r))
		}
	}
	if len(ev) == 0 {
		return ok("no interface errors")
	}
	sort.Strings(ev)
	return Result{Status: Warn, Summary: "interfaces are reporting errors", Evidence: ev,
		Why:  "Errors mean damaged frames or a driver fault. On hardware, suspect the cable, optics or a duplex mismatch; on a VM, the hypervisor.",
		Next: []string{"$ ip -s -s link", "$ ethtool -S <iface>"}}
}

func ifDrops(w Window) Result {
	if !w.live() {
		return skip("interface counters are not in a packet capture")
	}
	var ev []string
	for n, r := range ifRate(w, func(i model.Iface) float64 { return i.DropRate }) {
		if r >= 1 {
			ev = append(ev, fmt.Sprintf("%s: %.1f drops/s", n, r))
		}
	}
	if len(ev) == 0 {
		return ok("under 1 drop per second on every interface")
	}
	sort.Strings(ev)
	return Result{Status: Warn, Summary: "interfaces are dropping packets", Evidence: ev,
		Why:  "Receive drops mean the ring buffer overflowed or the packet was for a protocol or VLAN nobody here handles. Transmit drops mean the queue was full.",
		Next: []string{"$ ethtool -g <iface>", "$ tc -s qdisc show dev <iface>"}}
}

func saturation(w Window) Result {
	any := false
	for _, i := range w.Cur.Ifaces {
		if i.SpeedMbps == 0 || i.State != "up" {
			continue
		}
		any = true
		limit := float64(i.SpeedMbps) * 1e6 / 8
		rx := ifRate(w, func(g model.Iface) float64 { return g.RxRate })[i.Name]
		tx := ifRate(w, func(g model.Iface) float64 { return g.TxRate })[i.Name]
		if p := pct(max(rx, tx), limit); p >= 80 {
			dir := "receiving"
			if tx > rx {
				dir = "sending"
			}
			return Result{Status: Warn, Summary: fmt.Sprintf("%s is %s at %.0f%% of its %d Mb/s link", i.Name, dir, p, i.SpeedMbps),
				Why: "Near line rate, queues build and every connection sharing the link gets slower.", Next: []string{"See Overview (1) for the top talkers."}}
		}
	}
	if !any {
		return skip("no interface reports its link speed (common on VMs and Wi-Fi)")
	}
	return ok("links are under 80% of their speed")
}

func softnet(w Window) Result {
	if w.Cur.Host.OS != "linux" {
		return skip("Linux only")
	}
	d := w.avg(func(s *model.Snapshot) float64 { return s.Kernel.SoftnetDropRate })
	q := w.avg(func(s *model.Snapshot) float64 { return s.Kernel.SoftnetSqueezeRate })
	if d*w.secs() >= 1 {
		return Result{Status: Crit, Summary: fmt.Sprintf("%.1f packets/s dropped before reaching the network stack", d),
			Why:  "Packets arrive faster than a CPU can process them, so its backlog overflows. Often a single core handles all network interrupts.",
			Next: []string{"Spread interrupts over cores (RSS or RPS), or raise net.core.netdev_max_backlog.", "$ cat /proc/net/softnet_stat", "$ cat /proc/interrupts"}}
	}
	if q >= 50 {
		return Result{Status: Info, Summary: fmt.Sprintf("packet processing ran out of its time slice %.0f times/s", q),
			Why: "Nothing is dropped yet, but packets are waiting for CPU.", Next: []string{"$ sysctl net.core.netdev_budget"}}
	}
	return ok("the CPU is keeping up with packets")
}

func udpBuffers(w Window) Result {
	if !w.has("UdpRcvbufErrors") {
		return skip("no UDP counters on this system")
	}
	rx, tx := w.total("UdpRcvbufErrors"), w.total("UdpSndbufErrors")
	if rx+tx < 1 {
		return ok("no datagrams lost to full buffers")
	}
	r := Result{Status: Warn, Summary: fmt.Sprintf("%.0f datagrams dropped because a buffer was full", rx+tx),
		Why:  "A UDP application (DNS, QUIC, StatsD, syslog) is not reading fast enough. UDP has no retry, so this data is gone.",
		Next: []string{"Make the reader faster, or raise its SO_RCVBUF and net.core.rmem_max.", "$ ss -uamn", "$ sysctl net.core.rmem_max"}}
	r.Evidence = w.blame("dropped", w.count("UdpRcvbufErrors"), w.count("UdpSndbufErrors"))
	for i := range w.Cur.Conns {
		if c := &w.Cur.Conns[i]; c.Proto == "udp" && c.RecvQ > 0 {
			r.Evidence = append(r.Evidence, fmt.Sprintf("%s  %s  %d bytes unread", c.Local, c.Owner(), c.RecvQ))
		}
	}
	return r
}

func pathMTU(w Window) Result {
	if !w.live() {
		return skip("path MTU is not in a packet capture")
	}
	mtu := 0
	for _, i := range w.Cur.Ifaces {
		if i.Uplink && i.State == "up" {
			mtu = max(mtu, i.MTU)
		}
	}
	if mtu == 0 {
		return skip("no uplink interface")
	}
	by := map[string]int{}
	stuck := 0
	for i := range w.Cur.Conns {
		c := &w.Cur.Conns[i]
		if c.NS != "" || c.PMTU == 0 || c.Remote.Addr().IsLoopback() || int(c.PMTU) >= mtu {
			continue
		}
		by[fmt.Sprintf("%s: %d bytes, interface allows %d", c.Remote.Addr(), c.PMTU, mtu)]++
		if c.Retrans > 5 {
			stuck++
		}
	}
	if len(by) == 0 {
		return ok("no reduced path MTU seen")
	}
	r := Result{Status: Info, Summary: count(len(by), "destination has", "destinations have") + " a smaller path MTU", Evidence: top(by, 6, "%3d × %s"),
		Why:  "A tunnel or VPN on the path carries smaller packets. That is normal when path MTU discovery works. If ICMP is blocked, small requests succeed and large responses hang.",
		Next: []string{"Run MTU from Tools (0) against the destination."}}
	if stuck > 0 {
		r.Status = Warn
		r.Summary += fmt.Sprintf(", and %d of those connections are retransmitting", stuck)
	}
	return r
}

func fragmentation(w Window) Result {
	if !w.has("IpFragFails") {
		return skip("no IP counters on this system")
	}
	f, re := w.total("IpFragFails"), w.total("IpReasmFails")
	if f+re < 5 {
		return ok("no fragmentation failures")
	}
	return Result{Status: Warn, Summary: fmt.Sprintf("%.0f packets too big to forward, %.0f not reassembled", f, re),
		Why:  "Packets larger than the next link are being discarded. On overlay networks this usually means the pod MTU does not leave room for the tunnel header.",
		Next: []string{"The overlay interface's MTU should be the NIC's MTU minus the tunnel overhead (50 bytes for VXLAN).", "$ nstat -az IpFragFails IpReasmFails"}}
}

func timeWait(w Window) Result {
	if !w.live() {
		return skip("socket state is not in a packet capture")
	}
	n, lim := w.Cur.States["TIME_WAIT"], sysctlInt(w.Cur, "net.ipv4.tcp_max_tw_buckets")
	if lim > 0 && float64(n) >= 0.8*lim {
		return Result{Status: Warn, Summary: fmt.Sprintf("%d of %.0f allowed", n, lim), Why: "Above the limit the kernel destroys these early, which can corrupt a reused connection.",
			Next: []string{"Reuse connections with keep-alive."}}
	}
	if n >= 10000 {
		return Result{Status: Info, Summary: fmt.Sprintf("%d recently closed connections", n),
			Why: "Harmless by itself and cheap in memory, but it shows connections are opened and closed rather than reused.", Next: []string{"Enable HTTP keep-alive or connection pooling in the busiest client."}}
	}
	return ok(fmt.Sprintf("%d recently closed connections", n))
}

func tcpMemory(w Window) Result {
	k := w.Cur.Kernel
	if k.TCPMemHigh == 0 {
		return skip("TCP memory limits are not visible here")
	}
	p := pct(float64(k.TCPMemPages), float64(k.TCPMemHigh))
	sum := fmt.Sprintf("%.0f%% of the limit (%d MB)", p, k.TCPMemPages*4/1024)
	if p < 70 {
		return ok(sum)
	}
	return Result{Status: Crit, Summary: sum, Why: "At the limit the kernel shrinks windows and drops packets for every connection on the machine.",
		Next: []string{"Look for connections with large queues in Connections (3).", "$ cat /proc/net/sockstat", "$ sysctl net.ipv4.tcp_mem"}}
}

func neighbours(w Window) Result {
	lim := sysctlInt(w.Cur, "net.ipv4.neigh.default.gc_thresh3")
	if w.Cur.Routing == nil || lim == 0 {
		return skip("neighbour table limit is not visible here")
	}
	n := len(w.Cur.Routing.Neighs)
	if float64(n) < 0.8*lim {
		return ok(fmt.Sprintf("%d of %.0f entries", n, lim))
	}
	return Result{Status: Crit, Summary: fmt.Sprintf("%d of %.0f entries", n, lim),
		Why:  "When this table is full, the machine cannot reach addresses it has not talked to recently. Large flat networks and big clusters hit the default of 1024.",
		Next: []string{"Raise net.ipv4.neigh.default.gc_thresh1, gc_thresh2 and gc_thresh3 together.", "$ ip neigh | wc -l", "$ dmesg | grep neighbo"}}
}

func gateway(w Window) Result {
	if w.Cur.Routing == nil {
		return skip("routes are not available")
	}
	var gws []model.Route
	for _, r := range w.Cur.Routing.Routes {
		if r.Default() && !r.V6 {
			gws = append(gws, r)
		}
	}
	if len(gws) == 0 {
		return Result{Status: Info, Summary: "no IPv4 default route", Why: "Only directly connected networks are reachable. That is intentional on some isolated hosts, and an outage on any other.",
			Next: []string{"$ ip route"}}
	}
	state := map[string]string{}
	for _, n := range w.Cur.Routing.Neighs {
		state[n.IP] = n.State
	}
	for _, g := range gws {
		if st := state[g.Via]; st == "FAILED" || st == "INCOMPLETE" {
			return Result{Status: Crit, Summary: fmt.Sprintf("gateway %s on %s does not answer ARP", g.Via, g.Dev),
				Why: "The first hop is unreachable at the link layer, so nothing leaves this network. Suspect the wrong VLAN or subnet, a cable, or a dead router.", Next: []string{"$ ip neigh show " + g.Via, "$ arping -I " + g.Dev + " " + g.Via}}
		}
	}
	if gws[0].Via == "" {
		return ok("default route via " + gws[0].Dev)
	}
	return ok(fmt.Sprintf("%s via %s", gws[0].Via, gws[0].Dev))
}

func fileDescriptors(w Window) Result {
	if w.Cur.Host.OS != "linux" {
		return skip("Linux only")
	}
	var ev []string
	st := OK
	for _, p := range w.Cur.Procs {
		if p.Limit > 0 && float64(p.Open) >= 0.8*float64(p.Limit) {
			ev = append(ev, fmt.Sprintf("%s (pid %d): %d of %d", p.Name, p.PID, p.Open, p.Limit))
			st = Warn
			if float64(p.Open) >= 0.95*float64(p.Limit) {
				st = Crit
			}
		}
	}
	if st == OK {
		return ok("no networked process is near its limit")
	}
	return Result{Status: st, Summary: count(len(ev), "process", "processes") + " near the open-file limit", Evidence: ev,
		Why:  "Each connection uses a file descriptor. At the limit, accept() and connect() fail with \"too many open files\".",
		Next: []string{"Check for leaked connections (CLOSE_WAIT) before raising the limit.", "Raise LimitNOFILE in the systemd unit or the container runtime's ulimit."}}
}

func forwarding(w Window) Result {
	v, has := w.Cur.Kernel.Sysctl["net.ipv4.ip_forward"]
	if !has {
		return skip("forwarding setting is not visible here")
	}
	needs := ""
	if w.Cur.Host.Env == "k8s-node" {
		needs = "Kubernetes"
	}
	for _, f := range w.Cur.Ifaces {
		if needs == "" && (f.Name == "docker0" || strings.HasPrefix(f.Name, "br-")) {
			needs = "Docker"
		}
	}
	if needs == "" {
		return ok("not needed on this machine")
	}
	if v == "1" {
		return ok("enabled, as " + needs + " needs")
	}
	return Result{Status: Crit, Summary: "net.ipv4.ip_forward is off but " + needs + " needs it", Why: "Containers cannot reach anything outside this machine, and other nodes cannot reach its pods. Hardening scripts and sysctl reloads often switch it off.",
		Next: []string{"$ sysctl net.ipv4.ip_forward", "$ grep -r ip_forward /etc/sysctl.d /etc/sysctl.conf"}}
}

func loopbackListeners(w Window) Result {
	var ev []string
	wide := map[string]bool{}
	id := func(c *model.Conn) string { return fmt.Sprint(c.NS, "|", c.Local.Port()) }
	inContainer := func(c *model.Conn) bool {
		return c.NS != "" && c.Workload != "" || c.NS == "" && (w.Cur.Host.Env == "pod" || w.Cur.Host.Env == "container")
	}
	for i := range w.Cur.Conns {
		if c := &w.Cur.Conns[i]; c.State == "LISTEN" && !c.Local.Addr().IsLoopback() {
			wide[id(c)] = true
		}
	}
	any := false
	for i := range w.Cur.Conns {
		c := &w.Cur.Conns[i]
		if c.State != "LISTEN" || !inContainer(c) {
			continue
		}
		any = true
		// 127.0.0.11 is Docker's own embedded resolver.
		if c.Local.Addr().IsLoopback() && c.Local.Addr() != netip.MustParseAddr("127.0.0.11") && !wide[id(c)] {
			ev = append(ev, fmt.Sprintf("%s listens on %s", c.Owner(), c.Local))
		}
	}
	if !any {
		return skip("no container listeners visible")
	}
	if len(ev) == 0 {
		return ok("container services are reachable from outside their container")
	}
	if len(ev) > 8 {
		ev = append(ev[:8], fmt.Sprintf("and %d more", len(ev)-8))
	}
	return Result{Status: Info, Summary: count(len(ev), "container port", "container ports") + " only reachable from inside", Evidence: ev,
		Why:  "A service bound to 127.0.0.1 in a container refuses connections from everywhere else, including its own Service or published port. Fine for sidecars and admin ports.",
		Next: []string{"If clients get \"connection refused\", bind the service to 0.0.0.0 or ::."}}
}

func synCookies(w Window) Result {
	if !w.has("TcpExtSyncookiesSent") {
		return skip("no SYN cookie counter on this system")
	}
	n := w.total("TcpExtSyncookiesSent")
	if n < 1 {
		return ok("not in use")
	}
	return Result{Status: Warn, Summary: fmt.Sprintf("%.0f sent in %.0fs", n, w.secs()),
		Why:  "Half-open connections overflowed their queue, so the kernel fell back to SYN cookies. Either a burst of clients or a SYN flood.",
		Next: []string{"Many distinct sources that never finish the handshake suggest an attack.", "$ ss -tn state syn-recv", "$ sysctl net.ipv4.tcp_max_syn_backlog"}}
}
