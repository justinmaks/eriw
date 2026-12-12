package ui

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/justinmaks/eriw/internal/model"
)

func (a *App) ifaceTable() *table {
	th, fs := a.th, a.snap().Ifaces
	by := func(f func(model.Iface) float64) func(i, j int) bool {
		return func(i, j int) bool { return f(fs[i]) < f(fs[j]) }
	}
	hist := map[string][]float64{}
	for _, s := range a.past(40) {
		for _, f := range s.Ifaces {
			hist[f.Name] = append(hist[f.Name], f.RxRate+f.TxRate)
		}
	}
	bad := func(total uint64, rate float64) string {
		if rate > 0 {
			return th.warn.on(num(float64(total)))
		}
		return th.dim.on(num(float64(total)))
	}
	return &table{n: len(fs), none: "No interfaces.", key: func(i int) string { return fs[i].Name },
		text: func(i int) string {
			f := fs[i]
			return strings.Join(append([]string{f.Name, f.Kind, f.State, f.Driver, f.Peer, f.Master, f.MAC}, f.Addrs...), " ")
		},
		cols: []col{
			{title: "Interface", w: 16, flex: 1, cell: func(i int) string { return bold(th.text.on(fs[i].Name)) }, less: func(i, j int) bool { return fs[i].Name < fs[j].Name }},
			{title: "State", w: 5, cell: func(i int) string {
				if fs[i].State == "up" {
					return th.good.on("up")
				}
				return th.dim.on(fs[i].State)
			}, less: func(i, j int) bool { return fs[i].State < fs[j].State }},
			{title: "Kind", w: 9, prio: 2, cell: func(i int) string { return th.dim.on(fs[i].Kind) }, less: func(i, j int) bool { return fs[i].Kind < fs[j].Kind }},
			{title: "In", w: 10, right: true, cell: func(i int) string { return a.rate(fs[i].RxRate) }, less: by(func(f model.Iface) float64 { return f.RxRate })},
			{title: "Out", w: 10, right: true, cell: func(i int) string { return a.rate(fs[i].TxRate) }, less: by(func(f model.Iface) float64 { return f.TxRate })},
			{title: "Packets/s", w: 9, right: true, prio: 3, cell: func(i int) string { return th.text.on(num(fs[i].RxPPS + fs[i].TxPPS)) }, less: by(func(f model.Iface) float64 { return f.RxPPS + f.TxPPS })},
			{title: "Errors", w: 7, right: true, prio: 1, cell: func(i int) string { return bad(fs[i].RxErrs+fs[i].TxErrs, fs[i].ErrRate) }, less: by(func(f model.Iface) float64 { return float64(f.RxErrs + f.TxErrs) })},
			{title: "Drops", w: 7, right: true, prio: 1, cell: func(i int) string { return bad(fs[i].RxDrops+fs[i].TxDrops, fs[i].DropRate) }, less: by(func(f model.Iface) float64 { return float64(f.RxDrops + f.TxDrops) })},
			{title: "MTU", w: 6, right: true, prio: 4, cell: func(i int) string { return th.dim.on(fmt.Sprint(fs[i].MTU)) }, less: by(func(f model.Iface) float64 { return float64(f.MTU) })},
			{title: "Connects to", w: 14, flex: 2, prio: 5, cell: func(i int) string {
				f := fs[i]
				switch {
				case f.Peer != "":
					return th.text.on(f.Peer)
				case f.Master != "":
					return th.dim.on("in " + f.Master)
				case len(f.Addrs) > 0:
					return th.dim.on(f.Addrs[0])
				}
				return ""
			}},
			{title: "Last 40 readings", w: 20, prio: 6, cell: func(i int) string { return th.rx.on(spark(hist[fs[i].Name], 20)) }},
		}}
}

func (a *App) interfaces(w, h int) []string {
	th, s, st := a.th, a.snap(), a.state("ifaces")
	top := min(len(st.rows)+3, h/2)
	out := th.panel("Interfaces", "", a.drawTable(a.built["ifaces"], st, w-4, top-2, true), w, top)
	rest := h - top
	lw := w / 2
	var left []string
	title := "Interface"
	if i := st.selected(); i >= 0 && i < len(s.Ifaces) {
		f := s.Ifaces[i]
		title = f.Name
		kv := func(k, v string) {
			if v != "" && v != "0" {
				left = append(left, th.dim.on(fit(k, 11))+th.text.on(v))
			}
		}
		get := func(s *model.Snapshot) (float64, float64) {
			for _, g := range s.Ifaces {
				if g.Name == f.Name {
					return g.RxRate, g.TxRate
				}
			}
			return 0, 0
		}
		kv("Addresses", strings.Join(f.Addrs, ", "))
		kv("Hardware", strings.TrimSpace(f.MAC+"  "+f.Driver))
		if f.SpeedMbps > 0 {
			kv("Speed", fmt.Sprintf("%d Mb/s", f.SpeedMbps))
		}
		kv("Total", fmt.Sprintf("%s in, %s out", size(float64(f.RxBytes)), size(float64(f.TxBytes))))
		keys := make([]string, 0, len(f.ENA))
		for k := range f.ENA {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			left = append(left, th.dim.on(fit(strings.ReplaceAll(k, "_", " "), 32))+th.text.on(num(float64(f.ENA[k]))))
		}
		if ch := rest - 2 - len(left); ch >= 5 {
			left = append(a.throughput(get, lw-4, ch), left...)
		}
	}
	views := []string{"Routes", "Neighbours", "DNS settings"}
	v := a.view[scIfaces]
	return append(out, beside(th.panel(title, "", left, lw, rest), th.panel(views[v], "v: "+views[(v+1)%3], a.routing(v, w-lw-4), w-lw, rest))...)
}

func (a *App) routing(view, w int) (out []string) {
	th, r := a.th, a.snap().Routing
	if r == nil {
		return []string{th.dim.on("Not available.")}
	}
	switch view {
	case 0:
		dw := min(max(w/3, 14), 30)
		out = append(out, th.dim.on(fit("Destination", dw)+" "+fit("Via", 16)+" Interface"))
		for _, x := range r.Routes {
			via, c := x.Via, th.text
			if via == "" {
				via = "direct"
			}
			d := c.on(fit(x.Dst, dw))
			if x.Default() {
				d = bold(d)
			}
			out = append(out, d+" "+th.dim.on(fit(via, 16))+" "+c.on(x.Dev))
		}
	case 1:
		out = append(out, th.dim.on(fit("Address", 26)+" "+fit("Hardware", 18)+" "+fit("Interface", 12)+" State"))
		for _, n := range r.Neighs {
			c := th.dim
			if n.State == "FAILED" || n.State == "INCOMPLETE" {
				c = th.warn
			} else if n.State == "REACHABLE" {
				c = th.good
			}
			out = append(out, th.text.on(fit(n.IP, 26))+" "+th.dim.on(fit(n.MAC, 18))+" "+th.dim.on(fit(n.Dev, 12))+" "+c.on(n.State))
		}
	case 2:
		for _, l := range [][2]string{{"Resolvers", strings.Join(r.Resolvers, ", ")}, {"Search", strings.Join(r.Search, ", ")}, {"Options", strings.Join(r.Options, " ")}} {
			v := l[1]
			if v == "" {
				v = "none"
			}
			for i, t := range wrap(v, w-11) {
				out = append(out, th.dim.on(fit(map[bool]string{true: l[0]}[i == 0], 11))+th.text.on(t))
			}
		}
	}
	return
}

// Plain-language meaning of the counters people ask about.
var counterHelp = map[string]string{
	"TcpRetransSegs": "Segments sent again after loss", "TcpOutSegs": "Segments sent", "TcpInSegs": "Segments received",
	"TcpActiveOpens": "Connections opened from here", "TcpPassiveOpens": "Connections accepted here", "TcpAttemptFails": "Connects refused or failed",
	"TcpEstabResets": "Open connections cut by a reset", "TcpOutRsts": "Resets sent", "TcpInErrs": "Damaged segments received",
	"TcpExtListenOverflows": "Clients dropped: accept queue full", "TcpExtListenDrops": "Clients dropped while listening", "TcpExtTCPTimeouts": "Retransmission timer expired",
	"TcpExtTCPLostRetransmit": "A resent segment was lost too", "TcpExtTCPFastRetrans": "Losses repaired quickly", "TcpExtTCPSynRetrans": "Connection requests sent again",
	"TcpExtTCPAbortOnMemory": "Connections killed: out of TCP memory", "TcpExtTCPAbortOnTimeout": "Connections given up after retries", "TcpExtTCPAbortOnData": "Closed with unread data",
	"TcpExtTCPZeroWindowDrop": "Dropped: no receive window", "TcpExtTCPRcvQDrop": "Dropped: receive queue full", "TcpExtTCPBacklogDrop": "Dropped: socket was busy",
	"TcpExtSyncookiesSent": "SYN cookies sent (queue overflow)", "TcpExtTCPReqQFullDrop": "SYN dropped: queue full", "TcpExtTW": "Sockets entering TIME_WAIT",
	"TcpExtPruneCalled": "Receive memory squeezed", "TcpExtTCPMTUPFail": "Path MTU probe failed", "TcpExtTCPOFOQueue": "Segments that arrived out of order",
	"UdpInDatagrams": "Datagrams received", "UdpOutDatagrams": "Datagrams sent", "UdpNoPorts": "Datagrams for a closed port", "UdpInErrors": "Datagrams that failed",
	"UdpRcvbufErrors": "Datagrams lost: receive buffer full", "UdpSndbufErrors": "Datagrams lost: send buffer full",
	"IpInDiscards": "Packets dropped for lack of memory", "IpOutNoRoutes": "Packets with no route", "IpFragFails": "Packets too big to forward", "IpReasmFails": "Fragments not reassembled",
	"IpForwDatagrams": "Packets forwarded", "IpInAddrErrors": "Packets for a wrong address", "IpExtInOctets": "Bytes received", "IpExtOutOctets": "Bytes sent",
	"IcmpInDestUnreachs": "\"Unreachable\" messages received", "IcmpOutDestUnreachs": "\"Unreachable\" messages sent", "IcmpInTimeExcds": "\"TTL exceeded\" messages received",
}

func (a *App) counterTable() *table {
	th, k := a.th, a.snap().Kernel
	names := make([]string, 0, len(k.Counters))
	for n := range k.Counters {
		// Byte and ECN mark counts repeat what other counters say and, being the
		// biggest numbers, would push the telling ones off the screen.
		if counterHelp[n] == "" && (strings.HasSuffix(n, "Octets") || strings.HasSuffix(n, "ECTPkts") || strings.HasSuffix(n, "ECT0Pkts") || strings.HasSuffix(n, "ECT1Pkts")) {
			continue
		}
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		x, y := counterHelp[names[i]] != "", counterHelp[names[j]] != ""
		if x != y {
			return x // explained counters first when rates tie
		}
		return names[i] < names[j]
	})
	return &table{n: len(names), none: "No kernel counters here.", key: func(i int) string { return names[i] },
		text: func(i int) string { return names[i] + " " + counterHelp[names[i]] },
		cols: []col{
			{title: "Counter", w: 22, flex: 1, cell: func(i int) string { return th.text.on(names[i]) }, less: func(i, j int) bool { return names[i] < names[j] }},
			{title: "Per second", w: 11, right: true, cell: func(i int) string {
				if r := k.Rates[names[i]]; r > 0 {
					return th.text.on(num(r))
				}
				return th.faint.on("–")
			}, less: func(i, j int) bool { return k.Rates[names[i]] < k.Rates[names[j]] }},
			{title: "Total", w: 8, right: true, cell: func(i int) string { return th.dim.on(num(float64(k.Counters[names[i]]))) }, less: func(i, j int) bool { return k.Counters[names[i]] < k.Counters[names[j]] }},
			{title: "Meaning", w: 24, flex: 2, prio: 1, cell: func(i int) string { return th.dim.on(counterHelp[names[i]]) }},
		}}
}

var rttEdges = []float64{1, 3, 10, 30, 100, 300, 1000}
var rttNames = []string{"under 1 ms", "1–3 ms", "3–10 ms", "10–30 ms", "30–100 ms", "100–300 ms", "0.3–1 s", "over 1 s"}

// heatmap shows how round-trip times are spread and how that changes: time runs
// right, latency up, brightness is the number of connections.
func (a *App) heatmap(w int) []string {
	th := a.th
	cw := w - 12
	frames := a.past(cw)
	grid := make([][]int, len(frames))
	peak := 0
	for i, s := range frames {
		grid[i] = make([]int, len(rttNames))
		for j := range s.Conns {
			c := &s.Conns[j]
			if c.State != "ESTABLISHED" || c.RTT <= 0 || c.Remote.Addr().IsLoopback() {
				continue
			}
			b := sort.SearchFloat64s(rttEdges, c.RTT)
			grid[i][b]++
			peak = max(peak, grid[i][b])
		}
	}
	var out []string
	for b := len(rttNames) - 1; b >= 0; b-- {
		l := th.dim.on(fitRight(rttNames[b], 11)) + " " + strings.Repeat(" ", max(0, cw-len(frames)))
		for i := range frames {
			n := grid[i][b]
			if n == 0 {
				l += th.line.on("·")
				continue
			}
			lvl := 0
			if peak > 1 {
				lvl = int(math.Log(float64(n)) / math.Log(float64(peak)) * float64(len(th.ramp)-1))
			}
			l += th.ramp[lvl].on("█")
		}
		out = append(out, l)
	}
	key := th.dim.on("connections: 1 ")
	for _, c := range th.ramp {
		key += c.on("█")
	}
	return append(out, strings.Repeat(" ", 12)+key+th.dim.on(fmt.Sprintf(" %d", max(peak, 1))))
}

func (a *App) kernel(w, h int) []string {
	th, s := a.th, a.snap()
	lw := w
	if w >= 110 {
		lw = w * 11 / 20
	}
	left := th.panel("Kernel counters", "/ to search", a.drawTable(a.built["counters"], a.state("counters"), lw-4, h-2, true), lw, h)
	rw := w - lw
	if rw == 0 {
		return left
	}
	in := rw - 4
	heat := th.panel("Round-trip times of open connections", "last "+a.covered(in-12).String(), a.heatmap(in), rw, 11)
	var body []string
	use := func(name string, used, limit float64, text string) {
		f := used / limit
		c := th.rx
		if f >= 0.9 {
			c = th.bad
		} else if f >= 0.75 {
			c = th.warn
		}
		bw := max(8, in-46)
		g := gauge(f, bw)
		body = append(body, th.dim.on(fit(name, 22))+c.on(g)+th.line.on(strings.Repeat("░", bw-len([]rune(g))))+" "+th.text.on(text))
	}
	k := s.Kernel
	if k.ConntrackMax > 0 {
		use("Tracked connections", float64(k.ConntrackCount), float64(k.ConntrackMax), fmt.Sprintf("%s of %s", num(float64(k.ConntrackCount)), num(float64(k.ConntrackMax))))
	}
	if k.TCPMemHigh > 0 {
		use("TCP memory", float64(k.TCPMemPages), float64(k.TCPMemHigh), fmt.Sprintf("%s of %s", size(float64(k.TCPMemPages*4096)), size(float64(k.TCPMemHigh*4096))))
	}
	states := make([]string, 0, len(s.States))
	for n := range s.States {
		states = append(states, n)
	}
	sort.Slice(states, func(i, j int) bool {
		return s.States[states[i]] > s.States[states[j]] || s.States[states[i]] == s.States[states[j]] && states[i] < states[j]
	})
	if len(states) > 0 {
		body = append(body, "", th.dim.on("Sockets by state"))
		top := float64(s.States[states[0]])
		for i, n := range states {
			if i == 5 {
				break
			}
			body = append(body, a.stateInk(n).on(fit(n, 13))+th.text.on(fitRight(fmt.Sprint(s.States[n]), 7))+" "+th.rx.on(gauge(float64(s.States[n])/top, max(8, in-24))))
		}
	}
	keys := make([]string, 0, len(k.Sysctl))
	for n := range k.Sysctl {
		keys = append(keys, n)
	}
	sort.Strings(keys)
	body = append(body, "", th.dim.on("Settings"))
	for _, n := range keys {
		body = append(body, th.dim.on(fit(strings.TrimPrefix(n, "net."), min(40, in*3/5)))+" "+th.text.on(k.Sysctl[n]))
	}
	return beside(left, append(heat, th.panel("Limits and settings", "", body, rw, h-11)...))
}

func (a *App) workloadTable() *table {
	th, ws := a.th, a.snap().Workloads
	by := func(f func(model.Workload) float64) func(i, j int) bool {
		return func(i, j int) bool { return f(ws[i]) < f(ws[j]) }
	}
	kinds := map[string]string{"host": "host", "pod": "pod", "container": "container", "netns": "namespace", "hostnet": "on host network"}
	warn := func(v float64) string {
		if v > 0 {
			return th.warn.on(num(v))
		}
		return th.faint.on("–")
	}
	return &table{n: len(ws), none: "No workloads.", key: func(i int) string { return ws[i].ID },
		text: func(i int) string {
			return strings.Join(append([]string{ws[i].Name, ws[i].Kind, ws[i].Namespace}, ws[i].IPs...), " ")
		},
		cols: []col{
			{title: "Workload", w: 22, flex: 3, cell: func(i int) string { return bold(th.text.on(ws[i].Name)) }, less: func(i, j int) bool { return ws[i].Name < ws[j].Name }},
			{title: "Kind", w: 15, prio: 3, cell: func(i int) string { return th.dim.on(kinds[ws[i].Kind]) }, less: func(i, j int) bool { return ws[i].Kind < ws[j].Kind }},
			{title: "Address", w: 16, flex: 1, prio: 2, cell: func(i int) string { return th.dim.on(strings.Join(ws[i].IPs, ", ")) }},
			{title: "PID", w: 8, right: true, prio: 5, cell: func(i int) string { return th.dim.on(fmt.Sprint(ws[i].PID)) }},
			{title: "In", w: 10, right: true, cell: func(i int) string { return a.rate(ws[i].RxRate) }, less: by(func(x model.Workload) float64 { return x.RxRate })},
			{title: "Out", w: 10, right: true, cell: func(i int) string { return a.rate(ws[i].TxRate) }, less: by(func(x model.Workload) float64 { return x.TxRate })},
			{title: "Conns", w: 6, right: true, cell: func(i int) string { return th.text.on(fmt.Sprint(ws[i].Conns)) }, less: by(func(x model.Workload) float64 { return float64(x.Conns) })},
			{title: "Ports", w: 6, right: true, prio: 4, cell: func(i int) string { return th.text.on(fmt.Sprint(ws[i].Listen)) }, less: by(func(x model.Workload) float64 { return float64(x.Listen) })},
			{title: "Resent/s", w: 8, right: true, prio: 1, cell: func(i int) string { return warn(ws[i].RetransRate) }, less: by(func(x model.Workload) float64 { return x.RetransRate })},
			{title: "Drops/s", w: 8, right: true, prio: 1, cell: func(i int) string { return warn(ws[i].DropRate) }, less: by(func(x model.Workload) float64 { return x.DropRate })},
		}}
}

func (a *App) workloads(w, h int) []string {
	th, s := a.th, a.snap()
	var notes []string
	for _, l := range s.Limits {
		for i, x := range wrap(l, w-8) {
			notes = append(notes, map[bool]string{true: th.warn.on("! "), false: "  "}[i == 0]+th.dim.on(x))
		}
	}
	nh := 0
	if len(notes) > 0 {
		nh = min(len(notes)+2, h/3)
	}
	out := th.panel("Workloads: pods, containers and namespaces", "", a.drawTable(a.built["workloads"], a.state("workloads"), w-4, h-nh-2, true), w, h-nh)
	if nh > 0 {
		out = append(out, th.panel("What cannot be seen from here", "", notes, w, nh)...)
	}
	return out
}
