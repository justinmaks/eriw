// Package ui is the terminal interface. Everything on screen derives from a
// list of snapshots and a cursor into it, so live view, pause, rewind, replay
// and pcap analysis are the same code.
package ui

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/justinmaks/eriw/internal/capture"
	"github.com/justinmaks/eriw/internal/collect"
	"github.com/justinmaks/eriw/internal/diagnose"
	"github.com/justinmaks/eriw/internal/model"
	"github.com/justinmaks/eriw/internal/record"
	"github.com/justinmaks/eriw/internal/tools"
)

const (
	historyFrames = 600 // ten minutes at one second
	historyConns  = 250 // connections kept per past frame
	windowFrames  = 60  // what the checks look at
	frameRate     = 125 * time.Millisecond
	idleRate      = 500 * time.Millisecond // on screens where nothing moves
	minInterval   = 250 * time.Millisecond
)

type Config struct {
	Interval  time.Duration
	Collector collect.Collector // nil when replaying
	Frames    []*model.Snapshot // replay input
	Title     string            // file being replayed
	Capture   bool
	Iface     string
	Record    string
	NoAnim    bool
	Version   string
}

type screen int

const (
	scOverview screen = iota
	scDiagnose
	scConns
	scPorts
	scFlow
	scIfaces
	scKernel
	scWorkloads
	scPackets
	scTools
	nScreens
)

var screenNames = [nScreens]string{"Overview", "Diagnose", "Connections", "Ports", "Flow", "Interfaces", "Kernel", "Workloads", "Packets", "Tools"}
var shortNames = [nScreens]string{"View", "Diag", "Conn", "Port", "Flow", "Ifs", "Kern", "Work", "Pkt", "Tool"}

// session guards what the collection goroutine shares with key handlers.
type session struct {
	mu  sync.Mutex
	col collect.Collector
	cap *capture.Live
	rec *record.Writer
	// Readable without the lock, which is held for the length of a collection.
	recOn, capOn atomic.Bool
}

type App struct {
	cfg  Config
	ses  *session
	th   *theme
	w, h int

	frames []*model.Snapshot
	cur    int
	follow bool // live: stick to the newest frame. replay: playing
	speed  int

	names    map[string]string // IP -> best known name
	findings []diagnose.Result
	lanes    []lane
	phase    map[string]float64 // animation position per lane

	// Built once per reading, not per animation frame: on a machine with tens
	// of thousands of sockets that is the difference between 1% and 50% CPU.
	built    map[string]*table
	programs []ranked
	remotes  []ranked
	animAt   time.Time

	screen  screen
	tabs    map[string]*tstate
	view    map[screen]int // sub-view per screen
	detail  bool
	help    bool
	helpOff int
	typing  bool // editing the filter
	bits    bool

	toast   string
	toastAt time.Time
	toastOK bool

	tool toolState
	send func(tea.Msg)
}

type (
	snapMsg  struct{ s *model.Snapshot }
	errMsg   struct{ err error }
	noteMsg  struct{ text string }
	namesMsg map[string]string
	animMsg  time.Time
	playMsg  int // speed generation, so old timers die
	pollMsg  struct{}
)

func New(cfg Config) *App {
	a := &App{cfg: cfg, ses: &session{col: cfg.Collector}, th: &dark, follow: true, speed: 1,
		names: map[string]string{}, tabs: map[string]*tstate{}, view: map[screen]int{}, phase: map[string]float64{}}
	if a.replay() {
		for _, s := range cfg.Frames {
			a.learn(s)
		}
		a.frames = cfg.Frames
		a.refresh()
	}
	return a
}

func (a *App) replay() bool { return a.cfg.Collector == nil }

// Run blocks until the person quits.
func Run(cfg Config) error {
	a := New(cfg)
	p := tea.NewProgram(a)
	a.send = p.Send
	if cfg.Capture {
		if err := a.startCapture(cfg.Iface); err != nil {
			return err
		}
	}
	if cfg.Record != "" {
		if err := a.startRecording(cfg.Record); err != nil {
			return err
		}
	}
	_, err := p.Run()
	a.stopTool()
	a.ses.mu.Lock()
	defer a.ses.mu.Unlock()
	if a.ses.cap != nil {
		a.ses.cap.Stop()
	}
	if a.ses.rec != nil {
		if e := a.ses.rec.Close(); e == nil {
			fmt.Fprintln(os.Stderr, "Recording saved to", a.ses.rec.Path)
		} else if err == nil {
			err = e
		}
	}
	if a.ses.col != nil {
		a.ses.col.Close()
	}
	return err
}

func (a *App) Init() tea.Cmd {
	cmds := []tea.Cmd{tea.RequestBackgroundColor}
	if a.replay() {
		cmds = append(cmds, a.playTick())
	} else {
		cmds = append(cmds, a.collect())
	}
	if !a.cfg.NoAnim {
		cmds = append(cmds, a.animTick())
	}
	return tea.Batch(cmds...)
}

func (a *App) animTick() tea.Cmd {
	rate := frameRate
	if a.screen != scFlow && a.screen != scOverview {
		rate = idleRate // every tick redraws, and a still screen has nothing to redraw
	}
	return tea.Tick(rate, func(t time.Time) tea.Msg { return animMsg(t) })
}

func (a *App) playTick() tea.Cmd {
	sp := a.speed
	return tea.Tick(time.Second/time.Duration(sp), func(time.Time) tea.Msg { return playMsg(sp) })
}

// collect takes one snapshot off the UI goroutine.
func (a *App) collect() tea.Cmd {
	ses := a.ses
	return func() tea.Msg {
		ses.mu.Lock()
		defer ses.mu.Unlock()
		s := ses.col.Collect()
		if ses.cap != nil {
			known := s.Capture.Names
			s.Capture = ses.cap.Snapshot(s.Time)
			if s.Capture.Names == nil {
				s.Capture.Names = map[string]string{}
			}
			for ip, n := range known { // container and pod names beat DNS names
				s.Capture.Names[ip] = n
			}
			udpRates(s)
		}
		if ses.rec != nil {
			if err := ses.rec.Write(s); err != nil {
				ses.rec.Close()
				ses.rec = nil
				ses.recOn.Store(false)
				s.Limits = append(s.Limits, "recording stopped: "+err.Error())
			}
		}
		return snapMsg{s}
	}
}

// udpRates credits captured bytes to UDP sockets, which have no kernel counters.
func udpRates(s *model.Snapshot) {
	if s.Elapsed <= 0 {
		return
	}
	type k struct{ port uint16 }
	socks := map[k][]int{}
	for i := range s.Conns {
		if c := &s.Conns[i]; c.Proto == "udp" && c.NS == "" {
			socks[k{c.Local.Port()}] = append(socks[k{c.Local.Port()}], i)
		}
	}
	for _, f := range s.Capture.Flows {
		if f.Proto != "udp" {
			continue
		}
		best := -1
		for _, i := range socks[k{f.Local.Port()}] {
			c := &s.Conns[i]
			if c.Remote == f.Remote {
				best = i
				break
			}
			if c.Remote.Port() == 0 && (c.Local.Addr() == f.Local.Addr() || c.Local.Addr().IsUnspecified()) {
				best = i
			}
		}
		if best >= 0 {
			s.Conns[best].RxRate += float64(f.RxBytes) / s.Elapsed
			s.Conns[best].TxRate += float64(f.TxBytes) / s.Elapsed
		}
	}
}

func (a *App) learn(s *model.Snapshot) {
	for ip, n := range s.Capture.Names {
		if len(a.names) < 20000 || a.names[ip] != "" {
			a.names[ip] = n
		}
	}
}

func (a *App) push(s *model.Snapshot) {
	a.learn(s)
	if n := len(a.frames); n > 0 {
		a.frames[n-1].Trim(historyConns)
	}
	a.frames = append(a.frames, s)
	if len(a.frames) > historyFrames {
		a.frames[0] = nil
		a.frames = a.frames[1:]
		if !a.follow && a.cur > 0 {
			a.cur--
		}
	}
	if a.follow {
		a.cur = len(a.frames) - 1
		a.refresh()
	}
}

func (a *App) snap() *model.Snapshot {
	if len(a.frames) == 0 {
		return nil
	}
	return a.frames[a.cur]
}

// past returns up to n frames ending at the cursor.
func (a *App) past(n int) []*model.Snapshot { return a.frames[max(0, a.cur+1-n) : a.cur+1] }

func (a *App) series(n int, f func(*model.Snapshot) float64) []float64 {
	p := a.past(n)
	out := make([]float64, len(p))
	for i, s := range p {
		out[i] = f(s)
	}
	return out
}

// refresh recomputes what depends on the current frame.
func (a *App) refresh() {
	if a.snap() == nil {
		return
	}
	a.findings = diagnose.Run(a.past(windowFrames))
	a.lanes = a.buildLanes()
	a.programs = a.rank((*model.Conn).Owner)
	a.remotes = a.rank(func(c *model.Conn) string { return a.name(c.Remote.Addr().String()) })
	a.retable()
}

// retable updates the rows of every table on the visible screen.
func (a *App) retable() {
	if a.snap() == nil {
		return
	}
	a.built = a.tables()
	for name, t := range a.built {
		a.state(name).update(t)
	}
}

func (a *App) state(name string) *tstate {
	if a.tabs[name] == nil {
		s := &tstate{sort: -1}
		if d, ok := defaultSort[name]; ok {
			s.sort, s.desc = d, true
		}
		a.tabs[name] = s
	}
	return a.tabs[name]
}

// name gives an address its best label.
func (a *App) name(ip string) string {
	if n := a.names[ip]; n != "" {
		return n
	}
	return ip
}

func (a *App) say(ok bool, f string, args ...any) {
	a.toast, a.toastAt, a.toastOK = fmt.Sprintf(f, args...), time.Now(), ok
}

func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		a.w, a.h = m.Width, m.Height
	case tea.BackgroundColorMsg:
		if !m.IsDark() {
			a.th = &light
			a.refresh()
		}
	case snapMsg:
		a.push(m.s)
		// Never spend more than a fifth of the time collecting.
		return a, tea.Tick(max(a.cfg.Interval-m.s.Cost, 4*m.s.Cost, minInterval), func(time.Time) tea.Msg { return pollMsg{} })
	case pollMsg:
		return a, a.collect()
	case playMsg:
		if int(m) != a.speed {
			return a, nil // the speed changed; a newer timer is running
		}
		if a.follow && a.cur < len(a.frames)-1 {
			a.cur++
			a.refresh()
		}
		return a, a.playTick()
	case animMsg:
		a.animate(time.Time(m))
		return a, a.animTick()
	case noteMsg:
		a.say(true, "%s", m.text)
	case namesMsg:
		for ip, n := range m {
			if a.names[ip] == "" {
				a.names[ip] = n
			}
		}
		a.say(true, "Found names for %s", plural(len(m), "address", "addresses"))
		a.refresh()
	case errMsg:
		a.say(false, "%v", m.err)
	case toolLine:
		a.toolOutput(m)
	case toolDone:
		if m.gen == a.tool.gen {
			a.tool.running = false
		}
	case tea.PasteMsg:
		a.paste(m.Content)
	case tea.KeyPressMsg:
		return a, a.key(m)
	}
	return a, nil
}

func (a *App) paste(s string) {
	s = strings.TrimSpace(model.Clean(strings.ReplaceAll(s, "\n", " ")))
	if a.typing {
		st := a.focused()
		st.filter += s
		a.filterChanged()
	} else if a.screen == scTools && a.tool.editing {
		a.tool.input += s
	}
}

func (a *App) focused() *tstate { return a.state(a.focusName()) }

func (a *App) filterChanged() { a.focused().sel = 0; a.focused().key = ""; a.retable() }

func (a *App) key(m tea.KeyPressMsg) tea.Cmd {
	k := m.String()
	if k == "ctrl+c" {
		return tea.Quit
	}
	if a.help {
		switch k {
		case "down", "j":
			a.helpOff++
		case "up", "k":
			a.helpOff = max(0, a.helpOff-1)
		case "q":
			return tea.Quit
		default:
			a.help = false
		}
		return nil
	}
	if a.typing {
		st := a.focused()
		switch k {
		case "enter":
			a.typing = false
		case "esc":
			a.typing, st.filter = false, ""
			a.filterChanged()
		case "backspace":
			if r := []rune(st.filter); len(r) > 0 {
				st.filter = string(r[:len(r)-1])
				a.filterChanged()
			}
		case "ctrl+u":
			st.filter = ""
			a.filterChanged()
		default:
			if m.Text != "" {
				st.filter += m.Text
				a.filterChanged()
			}
		}
		return nil
	}
	if a.screen == scTools && a.tool.editing {
		a.toolKey(m)
		return nil
	}
	if len(k) == 1 && k[0] >= '0' && k[0] <= '9' {
		a.goTo(screen((int(k[0]-'0') + 9) % 10))
		return nil
	}
	st, tb := a.focused(), a.built[a.focusName()]
	move := func(d int) {
		if a.screen == scDiagnose {
			a.diagMove(d)
		} else if a.screen == scTools {
			a.tool.idx = max(0, min(a.tool.idx+d, len(tools.All)-1))
		} else if tb != nil {
			st.move(tb, d)
		}
	}
	switch k {
	case "q":
		return tea.Quit
	case "?":
		a.help, a.helpOff = true, 0
	case "tab":
		a.goTo((a.screen + 1) % nScreens)
	case "shift+tab":
		a.goTo((a.screen + nScreens - 1) % nScreens)
	case "down", "j":
		move(1)
	case "up", "k":
		move(-1)
	case "pgdown", "ctrl+d":
		move(max(st.page, 5))
	case "pgup", "ctrl+u":
		move(-max(st.page, 5))
	case "g", "home":
		move(-1 << 30)
	case "G", "end":
		move(1 << 30)
	case "space", " ":
		if a.follow = !a.follow; a.follow && !a.replay() {
			a.cur = len(a.frames) - 1
			a.refresh()
		}
	case "left":
		a.seek(-1)
	case "right":
		a.seek(1)
	case "shift+left":
		a.seek(-30)
	case "shift+right":
		a.seek(30)
	case "L":
		a.follow, a.cur = true, max(0, len(a.frames)-1)
		a.refresh()
	case "+", "=":
		if a.replay() && a.speed < 32 {
			a.speed *= 2
			return a.playTick()
		}
	case "-":
		if a.replay() && a.speed > 1 {
			a.speed /= 2
			return a.playTick()
		}
	case "u":
		a.bits = !a.bits
	case "/":
		a.typing = tb != nil
	case "esc":
		if st.filter != "" {
			st.filter = ""
			a.filterChanged()
		} else {
			a.detail = false
			a.stopTool()
		}
	case "s":
		if tb != nil {
			st.nextSort(tb)
			a.retable()
		}
	case "S":
		st.desc = !st.desc
		a.retable()
	case "v":
		if n := subViews[a.screen]; n > 0 {
			a.view[a.screen] = (a.view[a.screen] + 1) % n
			a.retable()
		}
	case "enter":
		if a.screen == scTools {
			a.tool.editing = true
		} else if a.screen == scDiagnose {
			a.jump()
		} else if a.screen == scWorkloads {
			if i := st.selected(); i >= 0 && a.snap().Workloads[i].Kind != "host" {
				name := a.snap().Workloads[i].Name
				a.goTo(scConns)
				a.focused().filter = name
				a.filterChanged()
			} else {
				a.goTo(scConns)
			}
		} else {
			a.detail = !a.detail
		}
	case "D":
		return a.lookupNames()
	case "R":
		a.toggleRecording()
	case "c":
		return a.toggleCapture()
	case "i":
		if a.screen == scPackets {
			return a.nextIface()
		}
	case "w":
		if a.screen == scPackets {
			a.togglePcap()
		}
	case "t":
		a.testSelected()
	case "n":
		if a.screen == scTools {
			a.nextNamespace()
		}
	case "x":
		a.stopTool()
	}
	return nil
}

// lookupNames asks the resolver who the remotes are. It runs only on request:
// reverse lookups tell the DNS server which addresses this machine talks to.
func (a *App) lookupNames() tea.Cmd {
	s := a.snap()
	if s == nil {
		return nil
	}
	var ips []string
	seen := map[string]bool{}
	for i := range s.Conns {
		r := s.Conns[i].Remote
		ip := r.Addr().String()
		if r.Port() != 0 && !r.Addr().IsLoopback() && !seen[ip] && a.names[ip] == "" && len(ips) < 200 {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		a.say(true, "Every remote already has a name")
		return nil
	}
	a.say(true, "Looking up %s", plural(len(ips), "address", "addresses"))
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		var mu sync.Mutex
		var wg sync.WaitGroup
		out, sem := namesMsg{}, make(chan struct{}, 16)
		for _, ip := range ips {
			wg.Go(func() {
				sem <- struct{}{}
				defer func() { <-sem }()
				if n, err := net.DefaultResolver.LookupAddr(ctx, ip); err == nil && len(n) > 0 {
					mu.Lock()
					out[ip] = model.Clean(strings.TrimSuffix(n[0], "."))
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		return out
	}
}

func (a *App) goTo(s screen) {
	if a.screen != s {
		a.screen, a.detail = s, false
		a.retable()
	}
}

func (a *App) seek(d int) {
	if len(a.frames) == 0 {
		return
	}
	a.follow = false
	a.cur = max(0, min(a.cur+d, len(a.frames)-1))
	a.refresh()
}

func (a *App) startRecording(path string) error {
	w, err := record.Create(path)
	if err != nil {
		return err
	}
	a.ses.mu.Lock()
	a.ses.rec = w
	a.ses.recOn.Store(true)
	a.ses.mu.Unlock()
	return nil
}

func stamp(ext string) string { return "eriw-" + time.Now().Format("20060102-150405") + ext }

func (a *App) toggleRecording() {
	if a.replay() {
		a.say(false, "Already looking at a recording")
		return
	}
	a.ses.mu.Lock()
	rec := a.ses.rec
	a.ses.rec = nil
	a.ses.recOn.Store(false)
	a.ses.mu.Unlock()
	if rec != nil {
		if err := rec.Close(); err != nil {
			a.say(false, "Recording: %v", err)
			return
		}
		a.say(true, "Saved %s. Open it with: eriw replay %s", rec.Path, rec.Path)
		return
	}
	path := stamp(".eriw")
	if err := a.startRecording(path); err != nil {
		a.say(false, "Cannot record: %v", err)
		return
	}
	a.say(true, "Recording to %s. Press R to stop.", path)
}

func (a *App) startCapture(iface string) error {
	l, err := capture.Start(iface)
	if err != nil {
		return err
	}
	a.ses.mu.Lock()
	a.ses.cap = l
	a.ses.capOn.Store(true)
	a.ses.mu.Unlock()
	return nil
}

// stopCapture runs as a command: it waits for the capture goroutine.
func (a *App) stopCapture(then func() error) tea.Cmd {
	ses := a.ses
	return func() tea.Msg {
		ses.mu.Lock()
		c := ses.cap
		ses.cap = nil
		ses.capOn.Store(false)
		ses.mu.Unlock()
		if c != nil {
			c.Stop()
		}
		if then != nil {
			if err := then(); err != nil {
				return errMsg{err}
			}
			return noteMsg{"Capturing"}
		}
		return noteMsg{"Capture stopped"}
	}
}

func (a *App) capturing() bool { return a.ses.capOn.Load() }

func (a *App) toggleCapture() tea.Cmd {
	if a.replay() {
		a.say(false, "Capture needs a live session")
		return nil
	}
	if a.capturing() {
		return a.stopCapture(nil)
	}
	if err := a.startCapture(a.cfg.Iface); err != nil {
		a.say(false, "%v", err)
		return nil
	}
	a.say(true, "Capturing. DNS, TLS and HTTP appear on Packets (9).")
	return nil
}

func (a *App) nextIface() tea.Cmd {
	s := a.snap()
	if a.replay() || s == nil {
		return nil
	}
	next := []string{""}
	for _, f := range s.Ifaces {
		if f.State == "up" {
			next = append(next, f.Name)
		}
	}
	to := next[0]
	for i, n := range next {
		if n == a.cfg.Iface && i+1 < len(next) {
			to = next[i+1]
		}
	}
	a.cfg.Iface = to
	if !a.capturing() {
		return nil
	}
	return a.stopCapture(func() error { return a.startCapture(to) })
}

func (a *App) togglePcap() {
	a.ses.mu.Lock()
	c := a.ses.cap
	a.ses.mu.Unlock()
	if c == nil {
		a.say(false, "Start a capture first (c)")
		return
	}
	if path, n := c.StopPcap(); path != "" {
		a.say(true, "Saved %s (%s)", path, size(float64(n)))
		return
	}
	path := stamp(".pcap")
	if err := c.WritePcap(path); err != nil {
		a.say(false, "Cannot write pcap: %v", err)
		return
	}
	a.say(true, "Writing packets, payloads included, to %s. Press w to stop.", path)
}

func (a *App) View() tea.View {
	v := tea.NewView(a.render())
	v.AltScreen = true
	v.WindowTitle = "eriw"
	return v
}

func (a *App) render() string {
	if a.w == 0 {
		return ""
	}
	if a.w < 60 || a.h < 16 {
		return fmt.Sprintf("eriw needs at least 60×16; this terminal is %d×%d.", a.w, a.h)
	}
	lines := []string{a.header(), a.tabBar()}
	bodyH := a.h - 3
	switch {
	case a.help:
		lines = append(lines, a.helpScreen(a.w, bodyH)...)
	case a.snap() == nil:
		lines = append(lines, block([]string{"", "  Taking the first reading…"}, a.w, bodyH)...)
	default:
		draw := [nScreens]func(w, h int) []string{a.overview, a.diagnose, a.connections, a.ports, a.flow, a.interfaces, a.kernel, a.workloads, a.packets, a.toolsScreen}
		lines = append(lines, block(draw[a.screen](a.w, bodyH), a.w, bodyH)...)
	}
	lines = append(lines, a.footer())
	for i := range lines {
		lines[i] = fit(lines[i], a.w)
	}
	return strings.Join(lines, "\n")
}

func (a *App) header() string {
	th, s := a.th, a.snap()
	left := " " + bold(th.rx.on("eriw"))
	if s == nil {
		return left
	}
	left += "  " + bold(th.text.on(s.Host.Name))
	parts := []string{}
	env := map[string]string{"ec2": "EC2", "k8s-node": "Kubernetes node", "pod": "pod", "container": "container"}[s.Host.Env]
	if t := s.Host.Cloud["type"]; t != "" {
		env = strings.TrimSpace(env + " " + t + " " + s.Host.Cloud["az"])
	}
	if env != "" {
		parts = append(parts, env)
	}
	parts = append(parts, s.Host.OS+" "+s.Host.Kernel)
	if s.Host.Source == "live" && !s.Host.Root {
		parts = append(parts, "limited: not root")
	}
	left += "  " + th.dim.on(strings.Join(parts, " · "))

	var right []string
	if a.ses.recOn.Load() {
		right = append(right, th.bad.on("● REC"))
	}
	if a.ses.capOn.Load() {
		right = append(right, th.tx.on("● CAPTURE"))
	}
	at := s.Time.Format("15:04:05")
	switch {
	case a.replay():
		st := "▶"
		if !a.follow {
			st = "⏸"
		}
		right = append(right, th.warn.on(fmt.Sprintf("%s REPLAY ×%d", st, a.speed))+" "+th.dim.on(fmt.Sprintf("%d/%d", a.cur+1, len(a.frames)))+" "+th.text.on(s.Time.Format("2006-01-02 15:04:05")))
	case a.follow:
		right = append(right, th.good.on("● LIVE")+" "+th.text.on(at))
	default:
		ago := a.frames[len(a.frames)-1].Time.Sub(s.Time).Round(time.Second)
		right = append(right, th.warn.on("⏸ PAUSED")+" "+th.text.on(at)+th.dim.on(fmt.Sprintf(" (%s ago)", ago)))
	}
	r := strings.Join(right, "  ") + " "
	return fit(left, a.w-ansi.StringWidth(r)-1) + " " + r
}

func (a *App) tabBar() string {
	th := a.th
	var parts []string
	bad := 0
	for _, f := range a.findings {
		if f.Status >= diagnose.Warn {
			bad++
		}
	}
	short := a.w < 118
	for i, n := range screenNames {
		if short && (a.w < 100 || screen(i) != a.screen) {
			n = shortNames[i]
		}
		if screen(i) == scDiagnose && bad > 0 {
			n += fmt.Sprintf(" %d", bad)
		}
		key := fmt.Sprint((i + 1) % 10)
		if screen(i) == a.screen {
			parts = append(parts, th.sel.bg(bold(th.text.on(" "+key+" "+n+" "))))
		} else {
			c := th.dim
			if screen(i) == scDiagnose && bad > 0 {
				c = th.warn
			}
			parts = append(parts, " "+th.faint.on(key)+" "+c.on(n)+" ")
		}
	}
	return strings.Join(parts, "")
}

func (a *App) footer() string {
	th := a.th
	if a.typing {
		return " " + th.text.on("Filter: "+a.focused().filter) + th.rx.on("█") + th.dim.on("   words must all match, !word excludes · enter keep · esc clear")
	}
	if a.toast != "" && time.Since(a.toastAt) < 6*time.Second {
		if a.toastOK {
			return " " + th.good.on("✔ ") + th.text.on(a.toast)
		}
		return " " + th.bad.on("✘ ") + th.text.on(a.toast)
	}
	hint := func(pairs ...string) string {
		var out []string
		for i := 0; i+1 < len(pairs); i += 2 {
			out = append(out, th.text.on(pairs[i])+" "+th.dim.on(pairs[i+1]))
		}
		return strings.Join(out, th.faint.on("  "))
	}
	var l string
	switch a.screen {
	case scOverview, scFlow:
		l = hint("space", "pause", "←→", "rewind", "D", "look up names", "c", "capture", "R", "record", "u", "bits/bytes")
	case scDiagnose:
		l = hint("↑↓", "select", "enter", "show evidence", "space", "pause", "←→", "rewind")
	case scConns:
		l = hint("↑↓", "select", "enter", "details", "/", "filter", "s", "sort", "S", "reverse", "t", "test target")
	case scPorts, scIfaces:
		l = hint("↑↓", "select", "v", "switch panel", "/", "filter", "s", "sort")
	case scKernel:
		l = hint("↑↓", "select", "/", "filter", "s", "sort", "←→", "rewind")
	case scWorkloads:
		l = hint("↑↓", "select", "enter", "its connections", "t", "run tools from here", "/", "filter", "s", "sort")
	case scPackets:
		l = hint("c", "start/stop", "v", "view", "i", "interface", "w", "write pcap", "/", "filter")
	case scTools:
		if a.tool.editing {
			l = hint("enter", "run", "↑↓", "choose tool", "esc", "done editing")
		} else {
			l = hint("↑↓", "choose tool", "enter", "edit target", "n", "run from namespace", "x", "stop")
		}
	}
	if st := a.focused(); st.filter != "" {
		l = th.warn.on("filter: "+st.filter) + "  " + l
	}
	r := th.dim.on("? help  q quit ")
	if s := a.snap(); s != nil && !a.replay() {
		r = th.faint.on(fmt.Sprintf("read in %s  ", s.Cost.Round(100*time.Microsecond))) + r
	}
	return " " + fit(l, a.w-ansi.StringWidth(r)-2) + " " + r
}
