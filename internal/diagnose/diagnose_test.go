package diagnose

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/justinmaks/eriw/internal/model"
)

// window builds ten healthy seconds and lets the test damage each one.
func window(damage func(i int, s *model.Snapshot)) []*model.Snapshot {
	var out []*model.Snapshot
	for i := range 10 {
		s := &model.Snapshot{Time: time.Unix(int64(i), 0), Elapsed: 1, States: map[string]int{},
			Host:   model.Host{OS: "linux", Source: "live", Env: "host"},
			Ifaces: []model.Iface{{Name: "eth0", Kind: "device", Uplink: true, State: "up", MTU: 1500, SpeedMbps: 1000}},
			Routing: &model.Routing{Resolvers: []string{"10.0.0.2"}, Routes: []model.Route{{Dst: "default", Via: "10.0.0.1", Dev: "eth0"}},
				Neighs: []model.Neigh{{IP: "10.0.0.1", State: "REACHABLE"}}},
			Kernel: model.Kernel{ConntrackMax: 1000, ConntrackCount: 10, TCPMemHigh: 1000, TCPMemPages: 10, Counters: map[string]uint64{},
				Rates: map[string]float64{"TcpOutSegs": 1000}, Sysctl: map[string]string{"net.ipv4.ip_local_port_range": "32768 60999", "net.ipv4.neigh.default.gc_thresh3": "1024",
					"net.ipv4.ip_forward": "1", "net.ipv4.tcp_max_tw_buckets": "65536"}}}
		for _, n := range []string{"TcpOutSegs", "TcpRetransSegs", "TcpExtListenOverflows", "TcpExtListenDrops", "TcpAttemptFails", "UdpRcvbufErrors", "IpFragFails", "TcpExtSyncookiesSent"} {
			s.Kernel.Counters[n] = 1
		}
		if damage != nil {
			damage(i, s)
		}
		out = append(out, s)
	}
	return out
}

func conns(s *model.Snapshot, n int, f func(i int, c *model.Conn)) {
	for i := range n {
		c := model.Conn{Proto: "tcp", State: "ESTABLISHED", Proc: "app", PID: 7, Local: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.5"), uint16(33000+i)), Remote: netip.MustParseAddrPort("10.9.9.9:5432")}
		f(i, &c)
		s.Conns = append(s.Conns, c)
		s.States[c.State]++
	}
}

func TestHealthyIsQuiet(t *testing.T) {
	for _, r := range Run(window(nil)) {
		if r.Status >= Info {
			t.Errorf("%s: %s %s", r.ID, r.Status, r.Summary)
		}
	}
	// One empty snapshot must neither panic nor raise an alarm.
	for _, r := range Run([]*model.Snapshot{{}}) {
		if r.Status >= Warn {
			t.Errorf("empty: %s: %s", r.ID, r.Summary)
		}
	}
	if Run(nil) != nil {
		t.Error("no data, yet results")
	}
}

func TestChecks(t *testing.T) {
	rate := func(k string, v float64) func(int, *model.Snapshot) {
		return func(_ int, s *model.Snapshot) { s.Kernel.Rates[k] = v }
	}
	pod := func(rates map[string]float64, busy float64) func(int, *model.Snapshot) {
		return func(_ int, s *model.Snapshot) {
			s.Kernel.Rates["TcpOutSegs"] = busy
			s.Workloads = []model.Workload{{Name: "this machine", Kind: "host"}, {Name: "shop/web", Kind: "pod", Rates: rates}}
		}
	}
	for _, c := range []struct {
		id     string
		want   Status
		say    string
		damage func(int, *model.Snapshot)
	}{
		{"retrans", Warn, "2.00%", rate("TcpRetransSegs", 20)},
		{"retrans", Crit, "8.00%", rate("TcpRetransSegs", 80)},
		{"retrans", OK, "", func(_ int, s *model.Snapshot) {
			s.Kernel.Rates = map[string]float64{"TcpOutSegs": 1, "TcpRetransSegs": .5}
		}}, // idle box
		// A small pod losing packets next to a busy healthy machine.
		{"retrans", Crit, "8.00% of segments resent in shop/web", pod(map[string]float64{"TcpOutSegs": 50, "TcpRetransSegs": 4}, 1e6)},
		{"retrans", OK, "", pod(map[string]float64{"TcpOutSegs": 2, "TcpRetransSegs": .5}, 1e6)},
		{"retrans", OK, "", pod(map[string]float64{"TcpOutSegs": 1, "TcpRetransSegs": 6, "TcpExtTCPSynRetrans": 6}, 1e6)}, // only unanswered connects
		{"listen", Crit, "dropped in shop/web", pod(map[string]float64{"TcpExtListenOverflows": 2}, 1)},
		{"udp", Warn, "dropped in shop/web", pod(map[string]float64{"UdpRcvbufErrors": 2}, 1)},
		{"refused", Warn, "in shop/web", pod(map[string]float64{"TcpAttemptFails": 5, "TcpActiveOpens": 10}, 1)},
		{"listen", Crit, "dropped", rate("TcpExtListenOverflows", 3)},
		{"listen", Warn, "1 listen queue nearly full", func(_ int, s *model.Snapshot) {
			conns(s, 1, func(_ int, c *model.Conn) { c.State, c.RecvQ, c.SendQ = "LISTEN", 120, 128 })
		}},
		{"conntrack", Warn, "80%", func(_ int, s *model.Snapshot) { s.Kernel.ConntrackCount = 800 }},
		{"conntrack", Crit, "95%", func(_ int, s *model.Snapshot) { s.Kernel.ConntrackCount = 950 }},
		{"conntrack", Skip, "", func(_ int, s *model.Snapshot) { s.Kernel.ConntrackMax = 0 }},
		{"ctdrop", Warn, "5.0", func(_ int, s *model.Snapshot) { s.Kernel.ConntrackDropRate = 5 }},
		{"ports", Crit, "10.9.9.9", func(_ int, s *model.Snapshot) {
			conns(s, 27000, func(_ int, c *model.Conn) { c.State = "TIME_WAIT" })
		}},
		{"ports", OK, "", func(_ int, s *model.Snapshot) { // same count, many destinations
			conns(s, 27000, func(i int, c *model.Conn) { c.Remote = netip.AddrPortFrom(c.Remote.Addr(), uint16(i+1)) })
		}},
		{"synsent", Warn, "3 connection attempts", func(_ int, s *model.Snapshot) { conns(s, 3, func(_ int, c *model.Conn) { c.State = "SYN_SENT" }) }},
		{"synsent", Warn, "15 to 10.9.9.9:5432", func(i int, s *model.Snapshot) { // gives up after two seconds and tries again
			conns(s, 3, func(j int, c *model.Conn) {
				c.State = "SYN_SENT"
				c.Local = netip.AddrPortFrom(c.Local.Addr(), uint16(40000+i/2*10+j))
			})
		}},
		{"synsent", OK, "", func(i int, s *model.Snapshot) { // one slow handshake that succeeds
			conns(s, 3, func(_ int, c *model.Conn) {
				if i < 5 {
					c.State = "SYN_SENT"
				}
			})
		}},
		{"synsent", OK, "", func(i int, s *model.Snapshot) { // brief handshakes, different each time
			conns(s, 3, func(j int, c *model.Conn) {
				c.State = "SYN_SENT"
				c.Local = netip.AddrPortFrom(c.Local.Addr(), uint16(40000+i*10+j))
			})
		}},
		{"refused", Warn, "failed", func(_ int, s *model.Snapshot) {
			s.Kernel.Rates["TcpAttemptFails"], s.Kernel.Rates["TcpActiveOpens"] = 5, 10
		}},
		{"closewait", Warn, "25", func(_ int, s *model.Snapshot) { conns(s, 25, func(_ int, c *model.Conn) { c.State = "CLOSE_WAIT" }) }},
		{"sendq", Warn, "cannot deliver", func(_ int, s *model.Snapshot) { conns(s, 1, func(_ int, c *model.Conn) { c.SendQ = 1 << 20 }) }},
		{"sendq", OK, "", func(_ int, s *model.Snapshot) {
			conns(s, 1, func(_ int, c *model.Conn) { c.SendQ, c.TxRate = 1<<20, 1e7 })
		}}, // busy upload
		{"recvq", Warn, "unread", func(_ int, s *model.Snapshot) { conns(s, 1, func(_ int, c *model.Conn) { c.RecvQ = 1 << 20 }) }},
		{"dns", Crit, "timeouts", func(_ int, s *model.Snapshot) {
			s.Capture.On = true
			s.Capture.DNS = []model.DNSEvent{{Name: "a", RCode: "TIMEOUT", Server: "x"}, {Name: "b", RCode: "NOERROR", MS: 1}}
		}},
		{"dns", Info, "do not exist", func(_ int, s *model.Snapshot) {
			s.Capture.On = true
			for range 4 {
				s.Capture.DNS = append(s.Capture.DNS, model.DNSEvent{Name: "a.svc.cluster.local", RCode: "NXDOMAIN", MS: 1})
			}
		}},
		{"resolver", Warn, "no resolver", func(_ int, s *model.Snapshot) { s.Routing.Resolvers = nil }},
		{"ena", Crit, "throttling", func(_ int, s *model.Snapshot) {
			s.Ifaces[0].ENA = map[string]uint64{"pps_allowance_exceeded": 9}
			s.Ifaces[0].ENARate = map[string]float64{"pps_allowance_exceeded": 9}
		}},
		{"ena", OK, "", func(_ int, s *model.Snapshot) { s.Ifaces[0].ENA = map[string]uint64{"pps_allowance_exceeded": 9} }}, // old, not growing
		{"iferr", Warn, "", func(_ int, s *model.Snapshot) { s.Ifaces[0].ErrRate = 2 }},
		{"ifdrop", Warn, "", func(_ int, s *model.Snapshot) { s.Ifaces[0].DropRate = 2 }},
		{"saturation", Warn, "sending at 90%", func(_ int, s *model.Snapshot) { s.Ifaces[0].TxRate = 112.5e6 }},
		{"softnet", Crit, "", func(_ int, s *model.Snapshot) { s.Kernel.SoftnetDropRate = 4 }},
		{"udp", Warn, "30 datagrams", rate("UdpRcvbufErrors", 3)},
		{"pmtu", Info, "1 destination has", func(_ int, s *model.Snapshot) { conns(s, 1, func(_ int, c *model.Conn) { c.PMTU = 1400 }) }},
		{"frag", Warn, "", rate("IpFragFails", 3)},
		{"timewait", Info, "", func(_ int, s *model.Snapshot) { s.States["TIME_WAIT"] = 20000 }},
		{"tcpmem", Crit, "90%", func(_ int, s *model.Snapshot) { s.Kernel.TCPMemPages = 900 }},
		{"neigh", Crit, "", func(_ int, s *model.Snapshot) { s.Routing.Neighs = make([]model.Neigh, 1000) }},
		{"gateway", Crit, "does not answer ARP", func(_ int, s *model.Snapshot) { s.Routing.Neighs[0].State = "FAILED" }},
		{"gateway", Info, "no IPv4 default", func(_ int, s *model.Snapshot) { s.Routing.Routes = nil }},
		{"fds", Crit, "1 process near", func(_ int, s *model.Snapshot) { s.Procs = []model.ProcFD{{PID: 1, Open: 1000, Limit: 1024, Name: "x"}} }},
		{"forward", Crit, "Kubernetes", func(_ int, s *model.Snapshot) { s.Host.Env = "k8s-node"; s.Kernel.Sysctl["net.ipv4.ip_forward"] = "0" }},
		{"loopback", Info, "127.0.0.1:8080", func(_ int, s *model.Snapshot) {
			conns(s, 1, func(_ int, c *model.Conn) {
				c.State, c.NS, c.Workload, c.Local = "LISTEN", "9", "shop/web", netip.MustParseAddrPort("127.0.0.1:8080")
			})
		}},
		{"syncookies", Warn, "", rate("TcpExtSyncookiesSent", 1)},
	} {
		t.Run(fmt.Sprint(c.id, "/", c.want), func(t *testing.T) {
			for _, r := range Run(window(c.damage)) {
				if r.ID == c.id {
					if r.Status != c.want || !strings.Contains(r.Summary+strings.Join(r.Evidence, " "), c.say) {
						t.Errorf("got %s: %s %q", r.Status, r.Summary, r.Evidence)
					}
					if r.Status >= Info && (r.Why == "" || len(r.Next) == 0) {
						t.Error("a problem must say what it means and what to do")
					}
					return
				}
			}
			t.Fatal("no such check")
		})
	}
}
