package ui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/justinmaks/eriw/internal/diagnose"
	"github.com/justinmaks/eriw/internal/model"
	"github.com/justinmaks/eriw/internal/tools"
)

// ---- Diagnose ----

func (a *App) diagIndex() int {
	st := a.state("diag")
	for i, f := range a.findings {
		if f.ID == st.key {
			return i
		}
	}
	return 0
}

func (a *App) diagMove(d int) {
	if len(a.findings) == 0 {
		return
	}
	i := max(0, min(a.diagIndex()+d, len(a.findings)-1))
	a.state("diag").key = a.findings[i].ID
	if i == 0 {
		a.state("diag").key = "" // stay on whatever is worst
	}
}

// jump opens the screen and filter that show a finding's evidence.
func (a *App) jump() {
	if len(a.findings) == 0 {
		return
	}
	to := map[string]struct {
		s      screen
		filter string
	}{"retrans": {scConns, "established"}, "listen": {scPorts, ""}, "conntrack": {scWorkloads, ""}, "ctdrop": {scKernel, ""}, "ports": {scConns, "outbound"},
		"synsent": {scConns, "syn_sent"}, "closewait": {scConns, "close_wait"}, "sendq": {scConns, "established"}, "recvq": {scConns, ""}, "dns": {scPackets, ""},
		"iferr": {scIfaces, ""}, "ifdrop": {scIfaces, ""}, "saturation": {scIfaces, ""}, "ena": {scIfaces, ""}, "timewait": {scConns, "time_wait"}, "udp": {scKernel, "udp"},
		"softnet": {scKernel, ""}, "syncookies": {scKernel, "syn"}, "tcpmem": {scKernel, ""}, "refused": {scKernel, "fails"}, "gateway": {scIfaces, ""}, "resolver": {scIfaces, ""},
		"neigh": {scIfaces, ""}, "frag": {scKernel, "frag"}, "loopback": {scPorts, "only"}, "forward": {scKernel, ""}, "pmtu": {scTools, ""}}
	t, has := to[a.findings[a.diagIndex()].ID]
	if !has {
		return
	}
	a.screen, a.detail = t.s, false
	if t.s == scPackets {
		a.view[scPackets] = 1
	}
	if n := a.focusName(); n != "" {
		a.state(n).filter = t.filter
	}
	a.retable()
}

func (a *App) diagnose(w, h int) []string {
	th := a.th
	lw := min(max(w*2/5, 30), 62)
	sel := a.diagIndex()
	st := a.state("diag")
	page := h - 2
	if sel < st.off {
		st.off = sel
	}
	if sel >= st.off+page {
		st.off = sel - page + 1
	}
	var list []string
	bad := 0
	for i, f := range a.findings {
		if f.Status >= diagnose.Warn {
			bad++
		}
		if i < st.off {
			continue
		}
		c := th.dim
		if f.Status >= diagnose.Info {
			c = th.text
		}
		l := a.mark(f.Status) + " " + c.on(fit(f.Name, 27)) + " " + th.dim.on(f.Summary)
		if i == sel {
			l = th.sel.bg(fit(l, lw-4))
		}
		list = append(list, l)
	}
	note := "all clear"
	if bad > 0 {
		note = plural(bad, "problem", "problems")
	}
	left := th.panel("Checks", note, list, lw, h)
	var r []string
	rw := w - lw
	para := func(c ink, s string) {
		for _, l := range wrap(s, rw-4) {
			r = append(r, c.on(l))
		}
	}
	title := ""
	if len(a.findings) > 0 {
		f := a.findings[sel]
		title = f.Name
		r = append(r, a.mark(f.Status)+" "+th.dim.on(f.Status.String()))
		for _, l := range wrap(f.Summary, rw-4) {
			r = append(r, bold(th.text.on(l)))
		}
		if len(f.Evidence) > 0 {
			r = append(r, "", th.dim.on("What was seen"))
			for _, e := range f.Evidence {
				para(th.text, e)
			}
		}
		if f.Why != "" {
			r = append(r, "", th.dim.on("What it means"))
			para(th.text, f.Why)
		}
		if len(f.Next) > 0 {
			r = append(r, "", th.dim.on("What to do"))
			for _, n := range f.Next {
				if strings.HasPrefix(n, "$ ") {
					r = append(r, "  "+th.rx.on(n))
				} else {
					para(th.text, n)
				}
			}
		}
		if f.Status == diagnose.OK {
			r = append(r, "", th.dim.on("Nothing to do."))
		}
	}
	return beside(left, th.panel(title, fmt.Sprintf("last %s", a.covered(windowFrames)), r, rw, h))
}

// ---- Packets ----

const eventRows = 500

// events gathers the newest entries across the frames up to the cursor.
func events[T any](a *App, get func(*model.Capture) []T) []T {
	var out []T
	for i := a.cur; i >= 0 && len(out) < eventRows; i-- {
		ev := get(&a.frames[i].Capture)
		for j := len(ev) - 1; j >= 0 && len(out) < eventRows; j-- {
			out = append(out, ev[j])
		}
	}
	return out
}

func clock(t time.Time) string { return t.Format("15:04:05.000") }

func (a *App) packetTable() *table {
	th := a.th
	when := func(t func(int) time.Time) col {
		return col{title: "Time", w: 12, prio: 2, cell: func(i int) string { return th.dim.on(clock(t(i))) }}
	}
	none := "Nothing captured yet."
	if s := a.snap(); !s.Capture.On {
		none = "Capture is off. Press c to start it (needs root). Packets stay on this machine, and payloads are kept only if you write a pcap with w."
	}
	took := func(v float64, slow float64) string {
		c := th.text
		if v > slow {
			c = th.warn
		}
		return c.on(msText(v))
	}
	switch a.view[scPackets] {
	case 1:
		ev := events(a, func(c *model.Capture) []model.DNSEvent { return c.DNS })
		return &table{n: len(ev), none: none, key: func(i int) string { return fmt.Sprint(ev[i].Time.UnixNano(), ev[i].Name, ev[i].Type) },
			text: func(i int) string {
				return strings.Join(append([]string{ev[i].Name, ev[i].Type, ev[i].RCode, ev[i].Server, ev[i].Client}, ev[i].Answers...), " ")
			},
			cols: []col{when(func(i int) time.Time { return ev[i].Time }),
				{title: "Type", w: 6, cell: func(i int) string { return th.dim.on(ev[i].Type) }, less: func(i, j int) bool { return ev[i].Type < ev[j].Type }},
				{title: "Name", w: 24, flex: 2, cell: func(i int) string { return th.text.on(ev[i].Name) }, less: func(i, j int) bool { return ev[i].Name < ev[j].Name }},
				{title: "Result", w: 9, cell: func(i int) string {
					c := map[string]ink{"NOERROR": th.good, "NXDOMAIN": th.warn}[ev[i].RCode]
					if c == "" {
						c = th.bad
					}
					return c.on(ev[i].RCode)
				}, less: func(i, j int) bool { return ev[i].RCode < ev[j].RCode }},
				{title: "Took", w: 8, right: true, cell: func(i int) string { return took(ev[i].MS, 500) }, less: func(i, j int) bool { return ev[i].MS < ev[j].MS }},
				{title: "Resolver", w: 16, prio: 1, cell: func(i int) string { return th.dim.on(ev[i].Server) }, less: func(i, j int) bool { return ev[i].Server < ev[j].Server }},
				{title: "Answers", w: 16, flex: 2, prio: 1, cell: func(i int) string { return th.dim.on(strings.Join(ev[i].Answers, " ")) }}}}
	case 2:
		ev := events(a, func(c *model.Capture) []model.TLSEvent { return c.TLS })
		return &table{n: len(ev), none: none, key: func(i int) string { return fmt.Sprint(ev[i].Time.UnixNano(), ev[i].Client) },
			text: func(i int) string {
				e := ev[i]
				return strings.Join([]string{e.SNI, e.Server, e.Client, e.Version, e.ALPN, e.Alert}, " ")
			},
			cols: []col{when(func(i int) time.Time { return ev[i].Time }),
				{title: "Server name", w: 24, flex: 2, cell: func(i int) string { return th.text.on(ev[i].SNI) }, less: func(i, j int) bool { return ev[i].SNI < ev[j].SNI }},
				{title: "Address", w: 21, flex: 1, prio: 1, cell: func(i int) string { return th.dim.on(ev[i].Server) }},
				{title: "TLS", w: 4, cell: func(i int) string {
					c := th.good
					if ev[i].Version < "1.2" {
						c = th.bad
					}
					return c.on(ev[i].Version)
				}, less: func(i, j int) bool { return ev[i].Version < ev[j].Version }},
				{title: "Protocol", w: 9, prio: 2, cell: func(i int) string { return th.dim.on(ev[i].ALPN) }},
				{title: "Handshake", w: 9, right: true, cell: func(i int) string { return took(ev[i].MS, 300) }, less: func(i, j int) bool { return ev[i].MS < ev[j].MS }},
				{title: "Alert", w: 18, cell: func(i int) string { return th.bad.on(ev[i].Alert) }, less: func(i, j int) bool { return ev[i].Alert < ev[j].Alert }}}}
	case 3:
		ev := events(a, func(c *model.Capture) []model.HTTPEvent { return c.HTTP })
		return &table{n: len(ev), none: none, key: func(i int) string { return fmt.Sprint(ev[i].Time.UnixNano(), ev[i].Client) },
			text: func(i int) string {
				e := ev[i]
				return fmt.Sprint(e.Method, " ", e.Host, e.Path, " ", e.Status, " ", e.Client, " ", e.Server)
			},
			cols: []col{when(func(i int) time.Time { return ev[i].Time }),
				{title: "Status", w: 6, cell: func(i int) string {
					c := th.good
					if ev[i].Status >= 500 {
						c = th.bad
					} else if ev[i].Status >= 400 {
						c = th.warn
					}
					return c.on(fmt.Sprint(ev[i].Status))
				}, less: func(i, j int) bool { return ev[i].Status < ev[j].Status }},
				{title: "Method", w: 7, cell: func(i int) string { return th.dim.on(ev[i].Method) }, less: func(i, j int) bool { return ev[i].Method < ev[j].Method }},
				{title: "Host", w: 18, flex: 1, cell: func(i int) string { return th.text.on(ev[i].Host) }, less: func(i, j int) bool { return ev[i].Host < ev[j].Host }},
				{title: "Path", w: 18, flex: 2, cell: func(i int) string { return th.text.on(ev[i].Path) }, less: func(i, j int) bool { return ev[i].Path < ev[j].Path }},
				{title: "Took", w: 8, right: true, cell: func(i int) string { return took(ev[i].MS, 1000) }, less: func(i, j int) bool { return ev[i].MS < ev[j].MS }},
				{title: "Client", w: 21, prio: 1, cell: func(i int) string { return th.dim.on(ev[i].Client) }}}}
	}
	ev := events(a, func(c *model.Capture) []model.Packet { return c.Packets })
	return &table{n: len(ev), none: none, key: func(i int) string { return fmt.Sprint(ev[i].Time.UnixNano(), ev[i].Src, ev[i].Info) },
		text: func(i int) string {
			p := ev[i]
			return strings.Join([]string{p.Iface, p.Proto, p.Src.String(), p.Dst.String(), a.name(p.Src.Addr().String()), a.name(p.Dst.Addr().String()), p.Info, map[bool]string{true: "out", false: "in"}[p.Out]}, " ")
		},
		cols: []col{when(func(i int) time.Time { return ev[i].Time }),
			{title: "Interface", w: 10, prio: 4, cell: func(i int) string { return th.dim.on(ev[i].Iface) }},
			{title: "", w: 1, cell: func(i int) string {
				if ev[i].Out {
					return th.tx.on("↑")
				}
				return th.rx.on("↓")
			}},
			{title: "", w: 5, cell: func(i int) string { return th.dim.on(ev[i].Proto) }},
			{title: "From", w: 21, flex: 1, cell: func(i int) string { return th.text.on(a.packetEnd(ev[i].Src)) }},
			{title: "To", w: 21, flex: 1, cell: func(i int) string { return th.text.on(a.packetEnd(ev[i].Dst)) }},
			{title: "Size", w: 6, right: true, prio: 3, cell: func(i int) string { return th.dim.on(fmt.Sprint(ev[i].Len)) }, less: func(i, j int) bool { return ev[i].Len < ev[j].Len }},
			{title: "What", w: 20, flex: 3, cell: func(i int) string {
				c := th.dim
				if ev[i].Bad {
					c = th.bad
				} else if !strings.Contains(ev[i].Info, "seq=") {
					c = th.text
				}
				return c.on(ev[i].Info)
			}}}}
}

func (a *App) packetEnd(p interface{ String() string }) string {
	return strings.TrimSuffix(p.String(), ":0")
}

func (a *App) packets(w, h int) []string {
	th, s := a.th, a.snap()
	names := []string{"Packets", "DNS", "TLS", "HTTP"}
	tabs := ""
	for i, n := range names {
		if i == a.view[scPackets] {
			tabs += th.sel.bg(bold(th.text.on(" "+n+" "))) + " "
		} else {
			tabs += th.dim.on(" "+n+" ") + " "
		}
	}
	iface := a.cfg.Iface
	if iface == "" {
		iface = "all interfaces"
	}
	info := th.dim.on("   on " + iface)
	if c := s.Capture; c.On {
		info = th.dim.on(fmt.Sprintf("   %s · %s packets", c.Iface, num(float64(c.Seen))))
		if n := int(c.Seen) - len(c.Packets); n > 0 && a.view[scPackets] == 0 {
			info += th.dim.on(fmt.Sprintf(", %d not listed", n))
		}
		if c.Dropped > 0 {
			info += th.warn.on(fmt.Sprintf(" · %d missed: too fast to read", c.Dropped))
		}
		if c.Err != "" {
			info += th.bad.on(" · " + c.Err)
		}
	}
	body := append([]string{tabs + info, ""}, a.drawTable(a.built[a.focusName()], a.state(a.focusName()), w-4, h-4, true)...)
	return th.panel("Packets", "newest first", body, w, h)
}

// ---- Tools ----

type toolState struct {
	idx     int
	input   string
	editing bool
	running bool
	gen     int
	cancel  context.CancelFunc
	lines   []tools.Line
	keys    map[string]int
	ns      string // namespace ID, "" for this machine
	nsName  string
	pid     int
}

type toolLine struct {
	gen  int
	line tools.Line
}
type toolDone struct{ gen int }

const maxToolLines = 2000

func (a *App) toolKey(m tea.KeyPressMsg) {
	t := &a.tool
	switch m.String() {
	case "enter":
		t.editing = false
		a.runTool()
	case "esc":
		t.editing = false
	case "up":
		t.idx = max(0, t.idx-1)
	case "down":
		t.idx = min(len(tools.All)-1, t.idx+1)
	case "backspace":
		if r := []rune(t.input); len(r) > 0 {
			t.input = string(r[:len(r)-1])
		}
	case "ctrl+u":
		t.input = ""
	case "tab":
		t.editing = false
		a.goTo((a.screen + 1) % nScreens)
	default:
		if len(t.input) < 500 {
			t.input += m.Text
		}
	}
}

func (a *App) runTool() {
	a.stopTool()
	t := &a.tool
	t.gen++
	t.lines, t.keys, t.running = nil, map[string]int{}, true
	ctx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	gen, send, tool, target := t.gen, a.send, tools.All[t.idx], t.input
	env := tools.Env{NS: t.ns, PID: t.pid}
	go func() {
		defer cancel()
		tool.Run(ctx, env, target, func(l tools.Line) { send(toolLine{gen, l}) })
		send(toolDone{gen})
	}()
}

func (a *App) stopTool() {
	if a.tool.cancel != nil {
		a.tool.cancel()
		a.tool.cancel = nil
	}
	a.tool.running = false
}

func (a *App) toolOutput(m toolLine) {
	t := &a.tool
	if m.gen != t.gen {
		return // from a run that was replaced
	}
	if m.line.Key != "" {
		if i, ok := t.keys[m.line.Key]; ok {
			t.lines[i] = m.line
			return
		}
		t.keys[m.line.Key] = len(t.lines)
	}
	if len(t.lines) < maxToolLines {
		t.lines = append(t.lines, m.line)
	} else if m.line.Key != "" {
		delete(t.keys, m.line.Key)
	}
}

// testSelected carries the highlighted row over to the tools screen.
func (a *App) testSelected() {
	s := a.snap()
	if s == nil {
		return
	}
	switch a.screen {
	case scConns:
		if i := a.state("conns").selected(); i >= 0 && s.Conns[i].Remote.Port() != 0 {
			a.tool.input = s.Conns[i].Remote.String()
		}
	case scWorkloads:
		if i := a.state("workloads").selected(); i >= 0 {
			w := s.Workloads[i]
			if w.Kind == "hostnet" || w.ID == "" {
				a.tool.ns, a.tool.nsName, a.tool.pid = "", "", 0
			} else {
				a.tool.ns, a.tool.nsName, a.tool.pid = w.ID, w.Name, w.PID
			}
		}
	default:
		return
	}
	a.screen, a.tool.idx, a.tool.editing = scTools, 0, true
}

func (a *App) nextNamespace() {
	s := a.snap()
	if s == nil || a.replay() {
		return
	}
	var ws []model.Workload
	for _, w := range s.Workloads {
		if w.ID != "" && w.Kind != "hostnet" {
			ws = append(ws, w)
		}
	}
	if len(ws) == 0 {
		a.say(false, "No other network namespaces are visible (needs root)")
		return
	}
	next := 0
	for i, w := range ws {
		if w.ID == a.tool.ns {
			next = i + 1
		}
	}
	if next == len(ws) {
		a.tool.ns, a.tool.nsName, a.tool.pid = "", "", 0
		return
	}
	a.tool.ns, a.tool.nsName, a.tool.pid = ws[next].ID, ws[next].Name, ws[next].PID
}

func (a *App) toolsScreen(w, h int) []string {
	th, t := a.th, &a.tool
	const lw = 24
	var list []string
	for i, x := range tools.All {
		if i == t.idx {
			list = append(list, th.sel.bg(fit(bold(th.text.on(x.Name)), lw-4)))
		} else {
			list = append(list, th.dim.on(x.Name))
		}
	}
	rw := w - lw
	cur := tools.All[t.idx]
	in := th.text.on(t.input)
	if t.input == "" {
		in = th.faint.on(cur.Example)
	}
	if t.editing {
		in = th.text.on(t.input) + th.rx.on("█")
		if t.input == "" {
			in += th.faint.on(" " + cur.Example)
		}
	}
	from := "this machine"
	if t.ns != "" {
		from = t.nsName
	}
	top := th.panel(cur.Name, "from "+from, []string{th.dim.on(cur.About), th.dim.on("Target ") + in}, rw, 4)
	var body []string
	for _, l := range t.lines {
		c := map[tools.Kind]ink{tools.Plain: th.text, tools.Good: th.good, tools.Warn: th.warn, tools.Bad: th.bad, tools.Dim: th.dim, tools.Head: th.text}[l.Kind]
		for _, x := range wrap(l.Text, rw-4) {
			x = c.on(x)
			if l.Kind == tools.Head {
				x = bold(x)
			}
			body = append(body, x)
		}
	}
	if vis := h - 6; len(body) > vis {
		body = body[len(body)-vis:]
	}
	note := ""
	if t.running {
		note = "running · x to stop"
	} else if len(t.lines) > 0 {
		note = "done"
	} else {
		body = []string{th.dim.on("Press enter, type a target, and press enter again to run.")}
	}
	if a.replay() {
		body = append([]string{th.warn.on("These run from this machine, now. They are not part of the recording."), ""}, body...)
	}
	return beside(th.panel("Tools", "", list, lw, h), append(top, th.panel("Result", note, body, rw, h-4)...))
}

// ---- Help ----

var helpText = []string{
	"#Moving around", "1-9, 0|Open a screen", "tab, shift+tab|Next or previous screen", "↑ ↓ j k, pgup, pgdn, g, G|Move in a list", "enter|Open details, or follow a finding to its evidence", "v|Switch panel or view",
	"#Finding things", "/|Filter. Words must all match; !word excludes", "s, S|Sort by the next column; reverse", "D|Look up names for remote addresses (asks your DNS server)", "t|Test the selected connection, or run tools from inside the selected workload", "esc|Clear the filter, close details, stop a tool",
	"#Time", "space|Pause or continue", "← →, with shift|Step back or forward, 1 or 30 readings", "L|Jump to now", "+ -|Replay speed",
	"#Recording and capture", "R|Start or stop recording this session", "c|Start or stop packet capture (needs root)", "i|Choose the capture interface", "w|Start or stop writing a pcap",
	"#Other", "u|Bytes or bits per second", "x|Stop the running tool", "n|Choose which namespace tools run from", "q|Quit",
	"#Reading the colours", "|Blue is always traffic in, orange is always traffic out.", "|✔ fine   i worth knowing   ! warning   ✘ critical   – could not run",
}

func (a *App) helpScreen(w, h int) []string {
	th := a.th
	var out []string
	for _, l := range helpText {
		if t, ok := strings.CutPrefix(l, "#"); ok {
			if len(out) > 0 {
				out = append(out, "")
			}
			out = append(out, bold(th.text.on(t)))
			continue
		}
		k, d, _ := strings.Cut(l, "|")
		if k == "" {
			out = append(out, "  "+th.dim.on(d))
		} else {
			out = append(out, "  "+th.rx.on(fit(k, 28))+th.dim.on(d))
		}
	}
	a.helpOff = max(0, min(a.helpOff, len(out)-(h-2)))
	return th.panel("Help", "any key closes · eriw "+a.cfg.Version, out[a.helpOff:], w, h)
}
