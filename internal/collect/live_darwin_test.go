package collect

import (
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLive checks the collector against facts this test creates itself, with
// the real output of the macOS tools.
func TestLive(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			io.Copy(io.Discard, c)
		}
	}()
	out, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Collect()

	var listener, client, rated bool
	s := c.Collect()
	for range 10 {
		out.Write(make([]byte, 1<<20))
		time.Sleep(500 * time.Millisecond)
		s = c.Collect()
		for _, n := range s.Conns {
			if n.State == "LISTEN" && n.Local.String() == ln.Addr().String() {
				listener = true
			}
			if n.Local.String() == out.LocalAddr().String() && n.Remote.String() == ln.Addr().String() {
				client = true
				rated = rated || n.TxRate > 0 && n.PID == os.Getpid()
			}
		}
		if listener && client && rated {
			break
		}
	}
	t.Logf("cost=%v conns=%d ifaces=%d routes=%d resolvers=%v sysctl=%v limits=%q", s.Cost, len(s.Conns), len(s.Ifaces),
		len(s.Routing.Routes), s.Routing.Resolvers, s.Kernel.Sysctl, s.Limits)
	if !listener || !client || !rated {
		t.Errorf("listener=%v client=%v process and rate=%v", listener, client, rated)
		t.Log("nettop:\n" + head(run("/usr/bin/nettop", "-x", "-n", "-L", "1")))
		t.Log("netstat:\n" + head(run("/usr/sbin/netstat", "-anW")))
	}
	if len(s.Routing.Routes) == 0 {
		t.Error("no routes")
	}
	// Either real counters or none. Zeros would pass for a healthy network.
	if n, ok := s.Kernel.Counters["TcpOutSegs"]; ok && n == 0 || !ok && os.Geteuid() == 0 {
		t.Errorf("counters as uid %d: %v\n%s", os.Geteuid(), s.Kernel.Counters, head(run("/usr/sbin/netstat", "-s", "-p", "tcp")))
	}
	up := false
	for _, f := range s.Ifaces {
		up = up || f.Uplink && f.State == "up" && f.RxBytes > 0
	}
	if !up {
		t.Errorf("no working interface: %+v", s.Ifaces)
	}
}

func head(s string) string {
	l := strings.Split(s, "\n")
	return strings.Join(l[:min(len(l), 40)], "\n")
}
