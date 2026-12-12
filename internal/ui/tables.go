package ui

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/justinmaks/eriw/internal/model"
	"github.com/justinmaks/eriw/internal/tools"
)

// Sub-views reachable with v, per screen.
var subViews = map[screen]int{scPorts: 2, scIfaces: 3, scPackets: 4}

// Column sorted largest-first when a table is first shown.
var defaultSort = map[string]int{"conns": 5, "listen": 5, "dest": 5, "ifaces": 3, "counters": 1, "workloads": 4}

func (a *App) focusName() string {
	switch a.screen {
	case scConns:
		return "conns"
	case scPorts:
		return [...]string{"listen", "dest"}[a.view[scPorts]]
	case scIfaces:
		return "ifaces"
	case scKernel:
		return "counters"
	case scWorkloads:
		return "workloads"
	case scPackets:
		return [...]string{"packets", "dns", "tls", "http"}[a.view[scPackets]]
	}
	return ""
}

func (a *App) tables() map[string]*table {
	if a.snap() == nil {
		return nil
	}
	switch a.screen {
	case scConns:
		return map[string]*table{"conns": a.connTable()}
	case scPorts:
		return map[string]*table{"listen": a.listenTable(), "dest": a.destTable()}
	case scIfaces:
		return map[string]*table{"ifaces": a.ifaceTable()}
	case scKernel:
		return map[string]*table{"counters": a.counterTable()}
	case scWorkloads:
		return map[string]*table{"workloads": a.workloadTable()}
	case scPackets:
		return map[string]*table{a.focusName(): a.packetTable()}
	}
	return nil
}

func (a *App) stateInk(s string) ink {
	switch s {
	case "ESTABLISHED", "CONNECTED":
		return a.th.good
	case "SYN_SENT", "CLOSE_WAIT", "RESET":
		return a.th.warn
	}
	return a.th.dim
}

// where shows both the name and the port of an endpoint.
func (a *App) where(p netip.AddrPort) string {
	if p.Port() == 0 {
		return "any"
	}
	ip := p.Addr().String()
	if n := a.names[ip]; n != "" {
		return fmt.Sprintf("%s:%d", n, p.Port())
	}
	return p.String()
}

func (a *App) connTable() *table {
	th, cs := a.th, a.snap().Conns
	text := func(i int) string {
		c := &cs[i]
		dir := "outbound"
		if c.Inbound {
			dir = "inbound"
		}
		return strings.Join([]string{c.Proto, c.State, c.Local.String(), c.Remote.String(), a.name(c.Remote.Addr().String()), c.Owner(), c.NAT, portName(c.Remote.Port()), dir, fmt.Sprint(c.PID)}, " ")
	}
	by := func(f func(*model.Conn) float64) func(i, j int) bool {
		return func(i, j int) bool { return f(&cs[i]) < f(&cs[j]) }
	}
	rtt := func(c *model.Conn) float64 {
		if c.State == "LISTEN" {
			return 0
		}
		return c.RTT
	}
	return &table{n: len(cs), text: text, none: "No sockets are open.",
		key: func(i int) string { return fmt.Sprint(cs[i].Key()) },
		cols: []col{
			{title: "", w: 3, cell: func(i int) string { return th.dim.on(cs[i].Proto) }},
			{title: "State", w: 11, cell: func(i int) string { return a.stateInk(cs[i].State).on(cs[i].State) }, less: func(i, j int) bool { return cs[i].State < cs[j].State }},
			{title: "Program", w: 16, flex: 2, cell: func(i int) string { return th.text.on(cs[i].Owner()) }, less: func(i, j int) bool { return cs[i].Owner() < cs[j].Owner() }},
			{title: "Local", w: 18, flex: 1, prio: 3, cell: func(i int) string { return th.dim.on(cs[i].Local.String()) }, less: func(i, j int) bool { return cs[i].Local.Port() < cs[j].Local.Port() }},
			{title: "Remote", w: 22, flex: 3, cell: func(i int) string {
				d := th.faint.on("→ ")
				if cs[i].Inbound {
					d = th.faint.on("← ")
				}
				if cs[i].State == "LISTEN" || cs[i].State == "BOUND" {
					return ""
				}
				s := d + th.text.on(a.where(cs[i].Remote))
				if cs[i].NAT != "" {
					s += th.dim.on(" ⇒ " + a.natName(cs[i].NAT))
				}
				return s
			}, less: func(i, j int) bool { return cs[i].Remote.String() < cs[j].Remote.String() }},
			{title: "In", w: 10, right: true, cell: func(i int) string { return a.rate(cs[i].RxRate) }, less: by(func(c *model.Conn) float64 { return c.RxRate })},
			{title: "Out", w: 10, right: true, cell: func(i int) string { return a.rate(cs[i].TxRate) }, less: by(func(c *model.Conn) float64 { return c.TxRate })},
			{title: "RTT", w: 8, right: true, prio: 1, cell: func(i int) string { return th.text.on(msText(rtt(&cs[i]))) }, less: by(rtt)},
			{title: "Resent", w: 7, right: true, prio: 2, cell: func(i int) string {
				c := th.dim
				if cs[i].RetransNew > 0 {
					c = th.warn
				}
				return c.on(fmt.Sprint(cs[i].Retrans))
			}, less: by(func(c *model.Conn) float64 { return float64(c.Retrans) })},
			{title: "Queue", w: 9, right: true, prio: 4, cell: func(i int) string {
				c := &cs[i]
				if c.State == "LISTEN" {
					return th.dim.on(fmt.Sprintf("%d/%d", c.RecvQ, c.SendQ))
				}
				if c.RecvQ+c.SendQ == 0 {
					return th.faint.on("0")
				}
				return th.text.on(size(float64(c.RecvQ + c.SendQ)))
			}, less: by(func(c *model.Conn) float64 {
				if c.State == "LISTEN" {
					return 0
				}
				return float64(c.RecvQ) + float64(c.SendQ)
			})},
		}}
}

func (a *App) natName(s string) string {
	if p, err := netip.ParseAddrPort(s); err == nil {
		return a.where(p)
	}
	return s
}

func (a *App) rate(v float64) string {
	if v < 0.5 {
		return a.th.faint.on("–")
	}
	return a.th.text.on(a.bps(v))
}

func (a *App) connections(w, h int) []string {
	th, st := a.th, a.state("conns")
	s := a.snap()
	t := a.built["conns"]
	dh := 0
	if a.detail && h > 20 {
		dh = 14
	}
	note := fmt.Sprintf("%d shown of %d", len(st.rows), s.ConnTotal)
	if len(s.Conns) < s.ConnTotal {
		note += fmt.Sprintf(" (history keeps the %d most active)", len(s.Conns))
	}
	out := th.panel("Connections", note, a.drawTable(t, st, w-4, h-dh-2, true), w, h-dh)
	if dh > 0 {
		if i := st.selected(); i >= 0 && i < len(s.Conns) {
			out = append(out, a.connDetail(&s.Conns[i], w, dh)...)
		}
	}
	return out
}

func (a *App) connDetail(c *model.Conn, w, h int) []string {
	th := a.th
	kv := func(k, v string) string { return th.dim.on(fit(k, 13)) + th.text.on(v) }
	lw := min(w/3, 48)
	mw := min(w/3, 46)
	rw := w - lw - mw
	left := []string{kv("Program", c.Owner()), kv("PID / user", fmt.Sprintf("%s / %d", map[bool]string{true: fmt.Sprint(c.PID), false: "unknown"}[c.PID > 0], c.UID)),
		kv("Local", c.Local.String()), kv("Remote", c.Remote.String())}
	if n := a.names[c.Remote.Addr().String()]; n != "" {
		left = append(left, kv("Known as", n))
	}
	if c.NAT != "" {
		left = append(left, kv("Really goes to", a.natName(c.NAT)))
	}
	if c.HasInfo {
		left = append(left, kv("Round trip", fmt.Sprintf("%s ± %s, best %s", msText(c.RTT), msText(c.RTTVar), msText(c.MinRTT))),
			kv("Window", fmt.Sprintf("%d segments of %d B", c.Cwnd, c.MSS)), kv("Path MTU", fmt.Sprint(c.PMTU)),
			kv("Resent", fmt.Sprintf("%d total, %d out of order", c.Retrans, c.OOO)), kv("Queues", fmt.Sprintf("%s unread, %s unsent", size(float64(c.RecvQ)), size(float64(c.SendQ)))),
			kv("Transferred", fmt.Sprintf("%s in, %s out", size(float64(c.RxBytes)), size(float64(c.TxBytes)))))
	}
	k := c.Key()
	get := func(s *model.Snapshot) (float64, float64) {
		for i := range s.Conns {
			if s.Conns[i].Key() == k {
				return s.Conns[i].RxRate, s.Conns[i].TxRate
			}
		}
		return 0, 0
	}
	var right []string
	for _, s := range readConn(c) {
		for i, l := range wrap(s, rw-6) {
			right = append(right, map[bool]string{true: th.rx.on("• "), false: "  "}[i == 0]+th.text.on(l))
		}
	}
	return beside(th.panel("Socket", "", left, lw, h), th.panel("Traffic", "", a.throughput(get, mw-4, h-2), mw, h), th.panel("What this says", "", right, rw, h))
}

// readConn puts the socket's numbers into words.
func readConn(c *model.Conn) (out []string) {
	say := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	switch c.State {
	case "LISTEN":
		say("Waiting for clients: %d queued of %d allowed.", c.RecvQ, c.SendQ)
		if c.Local.Addr().IsLoopback() {
			say("Bound to loopback, so only this machine can connect.")
		} else if c.Local.Addr().IsUnspecified() {
			say("Bound to every address. Anything that can route here can try to connect, unless a firewall stops it.")
		}
		return
	case "SYN_SENT":
		say("No answer from the remote yet. If this persists, a firewall is dropping packets or the host is down.")
	case "CLOSE_WAIT":
		say("The remote hung up, but the program has not closed its side. Many of these mean a leak in the program.")
	case "TIME_WAIT":
		say("Closed cleanly. The kernel holds the port for 60 seconds.")
	case "BOUND":
		say("A UDP socket. The kernel keeps no traffic counters for UDP; start a capture (c) to measure it.")
	}
	if !c.HasInfo || c.State != "ESTABLISHED" {
		return
	}
	if c.BusyUS > 1e6 {
		if p := 100 * float64(c.RwndLimUS) / float64(c.BusyUS); p >= 10 {
			say("%.0f%% of sending time was spent waiting for the remote to make room. The remote reads slowly.", p)
		}
		if p := 100 * float64(c.SndbufLimUS) / float64(c.BusyUS); p >= 10 {
			say("%.0f%% of sending time was limited by this socket's own send buffer. A larger buffer would go faster.", p)
		}
	}
	if c.MinRTT > 0 && c.RTT > 3*c.MinRTT && c.RTT-c.MinRTT > 20 {
		say("Round trips take %.0f times the best seen, so packets are queueing on the path.", c.RTT/c.MinRTT)
	}
	if segs := float64(c.TxBytes) / float64(max(c.MSS, 1)); c.Retrans > 5 && segs > 0 {
		if p := 100 * float64(c.Retrans) / segs; p >= 1 {
			say("About %.1f%% of segments had to be resent. The path is losing packets.", min(p, 100))
		}
	}
	if c.RecvQ > 64<<10 {
		say("%s has arrived but the program has not read it.", size(float64(c.RecvQ)))
	}
	if c.MSS > 0 && c.RTT > 0 {
		say("The current window allows about %sb/s.", si(float64(c.Cwnd)*float64(c.MSS)*8/(c.RTT/1000), 1000))
	}
	if c.IdleMS > 60000 {
		say("Idle for %s.", msText(float64(c.IdleMS)))
	}
	if len(out) <= 1 {
		out = append([]string{"Nothing unusual."}, out...)
	}
	return
}

type portRow struct {
	proto, owner, bind string
	port               uint16
	peers              int
	conns              int
	rx, tx             float64
	resent             int
	backlog, limit     uint32
	ns                 string
}

func bindText(a netip.Addr) string {
	switch {
	case a.IsLoopback():
		return "this machine only"
	case a.IsUnspecified():
		return "every address"
	}
	return a.String()
}

// listening has one row per served port: what is exposed and who is using it.
func (a *App) listening() []portRow {
	s := a.snap()
	type k struct {
		ns, proto string
		port      uint16
	}
	rows := map[k]*portRow{}
	var order []k
	for i := range s.Conns {
		c := &s.Conns[i]
		if c.State != "LISTEN" && c.State != "BOUND" {
			continue
		}
		id := k{c.NS, c.Proto, c.Local.Port()}
		b := bindText(c.Local.Addr())
		if r := rows[id]; r != nil {
			if !strings.Contains(r.bind, b) && r.bind != "every address" {
				if b == "every address" {
					r.bind = b
				} else {
					r.bind += ", " + b
				}
			}
			r.backlog += c.RecvQ
			if c.Proto == "udp" {
				r.rx += c.RxRate
				r.tx += c.TxRate
			}
			continue
		}
		r := &portRow{proto: c.Proto, owner: c.Owner(), bind: b, port: c.Local.Port(), backlog: c.RecvQ, limit: c.SendQ, ns: c.NS}
		if c.Proto == "udp" {
			r.rx, r.tx = c.RxRate, c.TxRate
		}
		rows[id] = r
		order = append(order, id)
	}
	peers := map[k]map[netip.Addr]bool{}
	for i := range s.Conns {
		c := &s.Conns[i]
		id := k{c.NS, c.Proto, c.Local.Port()}
		r := rows[id]
		if r == nil || !c.Inbound {
			continue
		}
		r.rx += c.RxRate
		r.tx += c.TxRate
		r.conns++
		if peers[id] == nil {
			peers[id] = map[netip.Addr]bool{}
		}
		peers[id][c.Remote.Addr()] = true
		r.resent += int(c.RetransNew)
	}
	out := make([]portRow, 0, len(order))
	for _, id := range order {
		rows[id].peers = len(peers[id])
		out = append(out, *rows[id])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].port < out[j].port })
	return out
}

// destinations groups outbound traffic by the port it goes to.
func (a *App) destinations() []portRow {
	s := a.snap()
	type k struct {
		proto string
		port  uint16
	}
	rows, peers, owners := map[k]*portRow{}, map[k]map[netip.Addr]bool{}, map[k]map[string]int{}
	for i := range s.Conns {
		c := &s.Conns[i]
		if c.Inbound || c.Remote.Port() == 0 || c.State == "LISTEN" {
			continue
		}
		id := k{c.Proto, c.Remote.Port()}
		if rows[id] == nil {
			rows[id], peers[id], owners[id] = &portRow{proto: c.Proto, port: id.port}, map[netip.Addr]bool{}, map[string]int{}
		}
		r := rows[id]
		r.rx += c.RxRate
		r.tx += c.TxRate
		r.conns++
		r.resent += int(c.RetransNew)
		peers[id][c.Remote.Addr()] = true
		owners[id][c.Owner()]++
	}
	var out []portRow
	for id, r := range rows {
		r.peers = len(peers[id])
		names := make([]string, 0, len(owners[id]))
		for n := range owners[id] {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			x, y := owners[id][names[i]], owners[id][names[j]]
			return x > y || x == y && names[i] < names[j]
		})
		r.owner = strings.Join(names, ", ")
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].port < out[j].port || out[i].port == out[j].port && out[i].proto < out[j].proto
	})
	return out
}

func (a *App) portCols(rs []portRow, extra col) []col {
	th := a.th
	by := func(f func(portRow) float64) func(i, j int) bool {
		return func(i, j int) bool { return f(rs[i]) < f(rs[j]) }
	}
	return []col{
		{title: "Port", w: 6, right: true, cell: func(i int) string { return bold(th.text.on(fmt.Sprint(rs[i].port))) }, less: by(func(r portRow) float64 { return float64(r.port) })},
		{title: "", w: 3, cell: func(i int) string { return th.dim.on(rs[i].proto) }},
		{title: "Service", w: 13, prio: 2, cell: func(i int) string { return th.dim.on(tools.Service(rs[i].port)) }},
		{title: "Program", w: 16, flex: 2, cell: func(i int) string { return th.text.on(rs[i].owner) }, less: func(i, j int) bool { return rs[i].owner < rs[j].owner }},
		extra,
		{title: "In", w: 10, right: true, cell: func(i int) string { return a.rate(rs[i].rx) }, less: by(func(r portRow) float64 { return r.rx })},
		{title: "Out", w: 10, right: true, cell: func(i int) string { return a.rate(rs[i].tx) }, less: by(func(r portRow) float64 { return r.tx })},
		{title: "Conns", w: 6, right: true, cell: func(i int) string { return th.text.on(fmt.Sprint(rs[i].conns)) }, less: by(func(r portRow) float64 { return float64(r.conns) })},
		{title: "Peers", w: 6, right: true, prio: 1, cell: func(i int) string { return th.text.on(fmt.Sprint(rs[i].peers)) }, less: by(func(r portRow) float64 { return float64(r.peers) })},
	}
}

func (a *App) listenTable() *table {
	th, rs := a.th, a.listening()
	cols := a.portCols(rs, col{title: "Reachable from", w: 17, flex: 1, cell: func(i int) string {
		c := th.dim
		if rs[i].bind == "every address" {
			c = th.text
		}
		return c.on(rs[i].bind)
	}, less: func(i, j int) bool { return rs[i].bind < rs[j].bind }})
	cols = append(cols, col{title: "Backlog", w: 9, right: true, prio: 3, cell: func(i int) string {
		if rs[i].proto == "udp" {
			return ""
		}
		c := th.dim
		if rs[i].limit > 0 && rs[i].backlog*5 >= rs[i].limit*4 {
			c = th.bad
		}
		return c.on(fmt.Sprintf("%d/%d", rs[i].backlog, rs[i].limit))
	}})
	return &table{n: len(rs), cols: cols, none: "Nothing is listening.", key: func(i int) string { return rs[i].ns + rs[i].proto + fmt.Sprint(rs[i].port) },
		text: func(i int) string {
			return fmt.Sprint(rs[i].port, " ", rs[i].proto, " ", tools.Service(rs[i].port), " ", rs[i].owner, " ", rs[i].bind)
		}}
}

func (a *App) destTable() *table {
	th, rs := a.th, a.destinations()
	cols := a.portCols(rs, col{title: "Resent now", w: 10, right: true, prio: 3, cell: func(i int) string {
		c := th.dim
		if rs[i].resent > 0 {
			c = th.warn
		}
		return c.on(fmt.Sprint(rs[i].resent))
	}, less: func(i, j int) bool { return rs[i].resent < rs[j].resent }})
	return &table{n: len(rs), cols: cols, none: "No outbound connections.", key: func(i int) string { return rs[i].proto + fmt.Sprint(rs[i].port) },
		text: func(i int) string {
			return fmt.Sprint(rs[i].port, " ", rs[i].proto, " ", tools.Service(rs[i].port), " ", rs[i].owner)
		}}
}

func (a *App) ports(w, h int) []string {
	th := a.th
	top := h * 3 / 5
	lt, dt := a.built["listen"], a.built["dest"]
	udp := "UDP traffic needs a capture (c)"
	if a.snap().Capture.On {
		udp = ""
	}
	return append(
		th.panel("Coming in: ports served here", udp, a.drawTable(lt, a.state("listen"), w-4, top-2, a.view[scPorts] == 0), w, top),
		th.panel("Going out: by destination port", "", a.drawTable(dt, a.state("dest"), w-4, h-top-2, a.view[scPorts] == 1), w, h-top)...)
}
