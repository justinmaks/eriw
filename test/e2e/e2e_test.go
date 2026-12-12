//go:build e2e && linux

// Package e2e causes real network faults and checks that eriw notices them.
// Run it with test/e2e/run.sh, which supplies a disposable privileged container.
package e2e

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/justinmaks/eriw/internal/capture"
	"github.com/justinmaks/eriw/internal/collect"
	"github.com/justinmaks/eriw/internal/diagnose"
	"github.com/justinmaks/eriw/internal/model"
	"github.com/justinmaks/eriw/internal/tools"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// expect polls until the named check reaches want.
func expect(t *testing.T, id string, want diagnose.Status) {
	t.Helper()
	c, err := collect.New(collect.Options{})
	must(t, err)
	defer c.Close()
	var frames []*model.Snapshot
	var last diagnose.Result
	for range 24 {
		frames = append(frames, c.Collect())
		for _, r := range diagnose.Run(frames) {
			if r.ID == id {
				if last = r; r.Status >= want {
					t.Logf("%s: %s\n  %s", r.Status, r.Summary, strings.Join(r.Evidence, "\n  "))
					return
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s stayed %s: %s", id, last.Status, last.Summary)
}

func TestCloseWaitLeak(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	var held []net.Conn
	for range 30 {
		c, err := net.Dial("tcp", l.Addr().String())
		must(t, err)
		s, err := l.Accept()
		must(t, err)
		held = append(held, s) // never closed: the bug
		c.Close()
	}
	expect(t, "closewait", diagnose.Warn)
	for _, s := range held {
		s.Close()
	}
}

func TestListenOverflow(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	must(t, err)
	defer unix.Close(fd)
	must(t, unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: 18081}))
	must(t, unix.Listen(fd, 1)) // and nobody accepts
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(time.Second)
		for range 20 {
			go (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", "127.0.0.1:18081")
		}
	}()
	expect(t, "listen", diagnose.Crit)
}

// TestBlackhole routes a subnet into a dummy interface, which swallows packets
// exactly as a firewall with a DROP rule does.
func TestBlackhole(t *testing.T) {
	d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "hole0"}}
	if err := netlink.LinkAdd(d); err != nil {
		t.Skip("no dummy interface support: ", err)
	}
	defer netlink.LinkDel(d)
	a, _ := netlink.ParseAddr("10.99.0.1/24")
	must(t, netlink.AddrAdd(d, a))
	must(t, netlink.LinkSetUp(d))
	must(t, netlink.NeighAdd(&netlink.Neigh{LinkIndex: d.Attrs().Index, IP: net.IPv4(10, 99, 0, 9), State: netlink.NUD_PERMANENT, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9}}))
	for range 3 {
		go net.DialTimeout("tcp", "10.99.0.9:5432", 20*time.Second)
	}
	expect(t, "synsent", diagnose.Warn)
	if out := tool(t, "check", tools.Env{}, "10.99.0.9:5432"); !strings.Contains(out, "breaks at TCP") {
		t.Error(out)
	}
}

func TestPacketLoss(t *testing.T) {
	lo, err := netlink.LinkByName("lo")
	must(t, err)
	q := netlink.NewNetem(netlink.QdiscAttrs{LinkIndex: lo.Attrs().Index, Handle: netlink.MakeHandle(1, 0), Parent: netlink.HANDLE_ROOT}, netlink.NetemQdiscAttrs{Loss: 15})
	if err := netlink.QdiscAdd(q); err != nil {
		t.Skip("no netem support: ", err)
	}
	defer netlink.QdiscDel(q)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	var stop atomic.Bool
	var wg sync.WaitGroup
	defer func() { stop.Store(true); wg.Wait() }() // a flood would drown later tests
	for range 4 {
		wg.Go(func() {
			c, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				return
			}
			defer c.Close()
			for !stop.Load() {
				c.SetWriteDeadline(time.Now().Add(time.Second))
				c.Write(make([]byte, 64<<10))
			}
		})
	}
	expect(t, "retrans", diagnose.Warn)
}

func TestUDPOverflow(t *testing.T) {
	p, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(t, err)
	defer p.Close()
	p.(*net.UDPConn).SetReadBuffer(4096)
	c, err := net.Dial("udp4", p.LocalAddr().String())
	must(t, err)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
				c.Write(make([]byte, 1000))
			}
		}
	}()
	expect(t, "udp", diagnose.Warn)
}

func tool(t *testing.T, id string, env tools.Env, target string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var mu sync.Mutex
	var sb strings.Builder
	for _, x := range tools.All {
		if x.ID == id {
			x.Run(ctx, env, target, func(l tools.Line) { mu.Lock(); sb.WriteString(l.Text + "\n"); mu.Unlock() })
		}
	}
	mu.Lock()
	defer mu.Unlock()
	return sb.String()
}

// TestNamespace starts a server in another network namespace. It must be seen
// from here, and be reachable only by a tool that runs inside that namespace.
func TestNamespace(t *testing.T) {
	if os.Getenv("E2E_CHILD") != "" {
		lo, err := netlink.LinkByName("lo")
		must(t, err)
		must(t, netlink.LinkSetUp(lo))
		l, err := net.Listen("tcp", "127.0.0.1:18090")
		must(t, err)
		for {
			if c, err := l.Accept(); err == nil {
				c.Close()
			}
		}
	}
	cmd := exec.Command("/proc/self/exe", "-test.run", "^TestNamespace$")
	cmd.Env = append(os.Environ(), "E2E_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	must(t, cmd.Start())
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(time.Second)

	c, err := collect.New(collect.Options{})
	must(t, err)
	defer c.Close()
	s := c.Collect()
	var found *model.Workload
	for i := range s.Workloads {
		if s.Workloads[i].PID == cmd.Process.Pid {
			found = &s.Workloads[i]
		}
	}
	if found == nil {
		t.Fatalf("namespace not found: %+v %q", s.Workloads, s.Limits)
	}
	seen := false
	for i := range s.Conns {
		seen = seen || s.Conns[i].NS == found.ID && s.Conns[i].State == "LISTEN" && s.Conns[i].Local.Port() == 18090 && s.Conns[i].PID == cmd.Process.Pid
	}
	if !seen {
		t.Error("listener in the other namespace is not visible")
	}
	if out := tool(t, "tcp", tools.Env{}, "127.0.0.1:18090"); !strings.Contains(out, "refused") {
		t.Errorf("reachable from the wrong namespace:\n%s", out)
	}
	in := tools.Env{NS: found.ID, PID: found.PID}
	if out := tool(t, "tcp", in, "127.0.0.1:18090"); !strings.Contains(out, "Healthy") {
		t.Errorf("not reachable from inside:\n%s", out)
	}
	if out := tool(t, "tcp", tools.Env{NS: "1", PID: found.PID}, "127.0.0.1:18090"); !strings.Contains(out, "no longer exists") {
		t.Errorf("a reused PID was trusted:\n%s", out)
	}
	// Namespace hops must not leak: this process is still where it started.
	for range 50 {
		var st unix.Stat_t
		must(t, unix.Stat("/proc/thread-self/ns/net", &st))
		if fmt.Sprint(st.Ino) == found.ID {
			t.Fatal("a thread was left in the other namespace")
		}
	}
}

func TestCapture(t *testing.T) {
	dns, err := net.ListenPacket("udp4", "127.0.0.1:53")
	must(t, err)
	defer dns.Close()
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := dns.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) == nil {
				m.Response, m.RCode = true, dnsmessage.RCodeServerFailure
				r, _ := m.Pack()
				dns.WriteTo(r, from)
			}
		}
	}()
	web, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	go http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer web.Close()

	l, err := capture.Start("")
	must(t, err)
	path := filepath.Join(t.TempDir(), "x.pcap")
	must(t, l.WritePcap(path))
	time.Sleep(300 * time.Millisecond)
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) { return net.Dial("udp4", "127.0.0.1:53") }}
	r.LookupHost(context.Background(), "broken.example.com.")
	resp, err := http.Get("http://" + web.Addr().String() + "/pay?card=4111")
	must(t, err)
	resp.Body.Close()
	time.Sleep(500 * time.Millisecond)
	got := l.Snapshot(time.Now())
	l.Stop()
	if len(got.DNS) == 0 || got.DNS[0].RCode != "SERVFAIL" || got.DNS[0].Name != "broken.example.com" {
		t.Errorf("DNS: %+v", got.DNS)
	}
	if len(got.HTTP) != 1 || got.HTTP[0].Status != 502 || got.HTTP[0].Path != "/pay" {
		t.Errorf("HTTP: %+v (seen %d, dropped %d)", got.HTTP, got.Seen, got.Dropped)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("pcap is readable by others: %v", st.Mode())
	}
	fr, err := capture.ReadPcap(path, netip.MustParseAddr("127.0.0.1"))
	must(t, err)
	n := 0
	for _, f := range fr {
		n += len(f.Capture.HTTP)
	}
	if n != 1 {
		t.Errorf("pcap replay found %d HTTP exchanges", n)
	}
}

// TestManySockets checks cost at a scale typical of a busy proxy.
func TestManySockets(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	go func() {
		for {
			if _, err := l.Accept(); err != nil {
				return
			}
		}
	}()
	var lim unix.Rlimit
	unix.Getrlimit(unix.RLIMIT_NOFILE, &lim)
	lim.Cur = lim.Max
	unix.Setrlimit(unix.RLIMIT_NOFILE, &lim)
	var held []net.Conn
	for range 20000 {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			break
		}
		held = append(held, c)
	}
	c, err := collect.New(collect.Options{})
	must(t, err)
	defer c.Close()
	var s *model.Snapshot
	for range 3 {
		s = c.Collect()
		t.Logf("%d sockets read in %v", len(s.Conns), s.Cost)
	}
	if len(s.Conns) < 2*len(held) || s.Cost > 2*time.Second {
		t.Errorf("%d sockets for %d connections in %v", len(s.Conns), len(held), s.Cost)
	}
	for _, c := range held {
		c.Close()
	}
}

// TestCaptureUnderFlood: when traffic outruns the capture, the loss must be reported.
func TestCaptureUnderFlood(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	web, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	go http.Serve(web, http.NotFoundHandler())
	defer web.Close()
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			c, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				return
			}
			defer c.Close()
			for !stop.Load() {
				c.Write(make([]byte, 1400))
			}
		})
	}
	defer func() { stop.Store(true); wg.Wait() }()
	rx := func() uint64 { lo, _ := netlink.LinkByName("lo"); return lo.Attrs().Statistics.RxPackets }
	c, err := capture.Start("lo")
	must(t, err)
	defer c.Stop()
	for i := range 6 {
		before := rx()
		resp, err := http.Get("http://" + web.Addr().String() + "/x")
		must(t, err)
		resp.Body.Close()
		time.Sleep(700 * time.Millisecond)
		s := c.Snapshot(time.Now())
		sent := rx() - before
		t.Logf("round %d: interface %d, seen %d, dropped %d, http %d", i, sent, s.Seen, s.Dropped, len(s.HTTP))
		if len(s.HTTP) == 0 && s.Dropped == 0 {
			t.Error("an exchange was lost and no loss was reported")
		}
	}
}
