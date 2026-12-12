package ui

import (
	"fmt"
	"math/rand"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/justinmaks/eriw/internal/model"
	"github.com/justinmaks/eriw/internal/record"
	"github.com/justinmaks/eriw/internal/tools"
)

func fixture(conns, frames int) []*model.Snapshot {
	r := rand.New(rand.NewSource(1))
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var out []*model.Snapshot
	for f := range frames {
		s := &model.Snapshot{Time: t0.Add(time.Duration(f) * time.Second), Elapsed: 1, ConnTotal: conns, States: map[string]int{"ESTABLISHED": conns, "LISTEN": 1},
			Host:   model.Host{Name: "node-1", OS: "linux", Kernel: "6.1", Source: "live", Env: "k8s-node", Root: true},
			Ifaces: []model.Iface{{Name: "eth0", Uplink: true, Kind: "device", State: "up", MTU: 9001, SpeedMbps: 10000, RxRate: r.Float64() * 1e8, TxRate: r.Float64() * 1e7, Addrs: []string{"10.0.0.1/24"}, ENA: map[string]uint64{"pps_allowance_exceeded": 4}}},
			Kernel: model.Kernel{Counters: map[string]uint64{"TcpOutSegs": 1000, "TcpRetransSegs": 90}, Rates: map[string]float64{"TcpOutSegs": 1000, "TcpRetransSegs": 90},
				Sysctl: map[string]string{"net.ipv4.ip_forward": "1"}, ConntrackCount: 95, ConntrackMax: 100, TCPMemPages: 1, TCPMemHigh: 10},
			Routing:   &model.Routing{Routes: []model.Route{{Dst: "default", Via: "10.0.0.254", Dev: "eth0"}}, Neighs: []model.Neigh{{IP: "10.0.0.254", State: "FAILED", Dev: "eth0"}}, Resolvers: []string{"10.96.0.10"}},
			Workloads: []model.Workload{{ID: "", Name: "this machine", Kind: "host"}, {ID: "42", Name: "shop/web-日本語", Kind: "pod", IPs: []string{"10.1.0.4"}, PID: 9}},
			Limits:    []string{"something could not be read because of a rather long explanation that has to wrap"},
			Capture: model.Capture{On: true, Seen: 10, Packets: []model.Packet{{Time: t0, Proto: "tcp", Src: netip.MustParseAddrPort("[2001:db8::1]:443"), Dst: netip.MustParseAddrPort("10.0.0.1:5"), Info: "SYN"}},
				DNS: []model.DNSEvent{{Time: t0, Name: strings.Repeat("long.", 30), RCode: "SERVFAIL", Type: "A"}}, TLS: []model.TLSEvent{{Time: t0, SNI: "a", Version: "1.0"}}, HTTP: []model.HTTPEvent{{Time: t0, Status: 500}}},
		}
		s.Conns = append(s.Conns, model.Conn{Proto: "tcp", State: "LISTEN", Local: netip.MustParseAddrPort("0.0.0.0:443"), RecvQ: 9, SendQ: 10, Proc: "nginx"})
		for i := range conns - 1 {
			s.Conns = append(s.Conns, model.Conn{Proto: "tcp", State: "ESTABLISHED", HasInfo: true, Local: netip.MustParseAddrPort("10.0.0.1:443"), Inbound: i%2 == 0, Proc: "nginx", Workload: "shop/web",
				Remote: netip.AddrPortFrom(netip.AddrFrom4([4]byte{byte(i%200 + 1), byte(i >> 16), byte(i >> 8), byte(i)}), uint16(1024+i%60000)), RxRate: r.Float64() * 1e6, TxRate: r.Float64() * 1e5, RTT: r.Float64() * 400, MSS: 1448, Cwnd: 10, TxBytes: 1e6, Retrans: 20, NAT: "10.1.0.4:8080"})
		}
		out = append(out, s)
	}
	return out
}

func press(a *App, keys ...string) {
	for _, k := range keys {
		m := tea.KeyPressMsg{Text: k}
		switch k {
		case "enter":
			m = tea.KeyPressMsg{Code: tea.KeyEnter}
		case "esc":
			m = tea.KeyPressMsg{Code: tea.KeyEscape}
		case "down":
			m = tea.KeyPressMsg{Code: tea.KeyDown}
		case "left":
			m = tea.KeyPressMsg{Code: tea.KeyLeft}
		default:
			m.Code = []rune(k)[0]
		}
		a.Update(m)
	}
}

// TestLayout renders every screen at many sizes. A line of the wrong width
// corrupts the whole terminal, so this is checked exactly.
func TestLayout(t *testing.T) {
	a := New(Config{Frames: fixture(80, 90)})
	a.cur = 89
	a.refresh()
	a.tool.lines = []tools.Line{{Text: strings.Repeat("word ", 60)}}
	for _, sz := range [][2]int{{60, 16}, {80, 24}, {99, 30}, {100, 30}, {117, 40}, {160, 50}, {250, 80}} {
		a.w, a.h = sz[0], sz[1]
		for sc := range nScreens {
			a.goTo(sc)
			for range 4 {
				for _, detail := range []bool{false, true} {
					a.detail = detail
					lines := strings.Split(a.render(), "\n")
					if len(lines) != a.h {
						t.Fatalf("%s at %v: %d lines", screenNames[sc], sz, len(lines))
					}
					for i, l := range lines {
						if w := ansi.StringWidth(l); w != a.w {
							t.Fatalf("%s at %v: line %d is %d wide: %q", screenNames[sc], sz, i, w, ansi.Strip(l))
						}
					}
				}
				press(a, "v")
			}
		}
		a.help = true
		a.render()
		a.help = false
	}
	a.w, a.h = 20, 5
	if !strings.Contains(a.render(), "needs at least") {
		t.Error("tiny terminal not handled")
	}
}

func TestEmptySnapshot(t *testing.T) {
	a := New(Config{Frames: []*model.Snapshot{{}}})
	a.w, a.h = 120, 40
	for sc := range nScreens {
		a.goTo(sc)
		press(a, "down", "enter", "s", "S", "t", "esc", "esc")
		a.screen = sc
		a.render()
	}
}

func TestFilterSortSelect(t *testing.T) {
	a := New(Config{Frames: fixture(80, 10)})
	a.w, a.h = 140, 40
	press(a, "3", "/", "l", "i", "s", "t", "e", "n", "enter")
	if st := a.state("conns"); len(st.rows) != 1 {
		t.Fatalf("filter kept %d rows", len(st.rows))
	}
	press(a, "esc", "/", "!", "o", "u", "t", "b", "o", "u", "n", "d", "enter")
	for _, i := range a.state("conns").rows {
		if !a.snap().Conns[i].Inbound {
			t.Fatal("exclusion failed")
		}
	}
	press(a, "esc", "down", "down")
	st := a.state("conns")
	key := a.snap().Conns[st.selected()].Key()
	a.seek(3) // rates change, so rows reorder
	if a.snap().Conns[st.selected()].Key() != key {
		t.Error("selection did not follow its connection")
	}
}

func TestToolSelection(t *testing.T) {
	a := New(Config{Frames: fixture(5, 5)})
	press(a, "0", "down", "down")
	if a.tool.idx != 2 {
		t.Error("arrows do not choose a tool:", a.tool.idx)
	}
	press(a, "enter", "9", "q") // while typing, keys are text
	if a.screen != scTools || a.tool.input != "9q" {
		t.Error(a.screen, a.tool.input)
	}
}

func TestTimeTravel(t *testing.T) {
	a := New(Config{Frames: fixture(5, 50)})
	a.seek(20)
	if a.cur != 20 || a.follow {
		t.Fatal(a.cur, a.follow)
	}
	a.seek(-1000)
	a.seek(1000)
	if a.cur != 49 {
		t.Fatal(a.cur)
	}
	press(a, " ")
	if !a.follow {
		t.Error("space did not resume")
	}
}

func TestHistoryIsBounded(t *testing.T) {
	a := New(Config{Frames: fixture(1, 1)})
	for _, s := range fixture(400, historyFrames+50) {
		a.push(s)
	}
	if len(a.frames) != historyFrames || len(a.frames[0].Conns) != historyConns || a.frames[0].ConnTotal != 400 {
		t.Error(len(a.frames), len(a.frames[0].Conns), a.frames[0].ConnTotal)
	}
}

func TestRecordingRoundTripAndTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.eriw")
	w, err := record.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := record.Create(path); err == nil {
		t.Fatal("overwrote a recording")
	}
	fr := fixture(20, 5)
	fr[0].Host.Name = "evil\x1b]0;pwned\x07"
	fr[0].Capture.Names = map[string]string{"1.1.1.1\x1b[2J": "x\x1b[2J"}
	for _, s := range fr {
		if err := w.Write(s); err != nil {
			t.Fatal(err)
		}
	}
	// Not closed: this is what a crash leaves behind.
	got, err := record.Read(path)
	if err != nil || len(got) != 5 || got[4].Conns[3].Remote != fr[4].Conns[3].Remote {
		t.Fatal(len(got), err)
	}
	a := New(Config{Frames: got})
	a.w, a.h, a.cur = 120, 40, 0
	a.refresh()
	colour := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	if rest := colour.ReplaceAllString(a.render(), ""); strings.ContainsAny(rest, "\x1b\x07") {
		t.Error("escape sequence from a recording reached the screen")
	}
}

func BenchmarkRefresh50k(b *testing.B) {
	fr := fixture(50000, 3)
	a := New(Config{Frames: fr})
	a.w, a.h, a.screen = 160, 50, scConns
	for b.Loop() {
		a.refresh()
	}
}

func BenchmarkRender50k(b *testing.B) {
	fr := fixture(50000, 3)
	for _, sc := range []screen{scOverview, scConns, scPorts, scFlow, scKernel} {
		b.Run(fmt.Sprint(screenNames[sc]), func(b *testing.B) {
			a := New(Config{Frames: fr})
			a.w, a.h = 160, 50
			a.goTo(sc)
			for b.Loop() {
				a.render()
			}
		})
	}
}
