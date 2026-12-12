package collect

import (
	"net"
	"os"
	"testing"
	"time"
)

// TestLive checks the collector against facts this test creates itself.
func TestLive(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			buf := make([]byte, 1<<16)
			for {
				if _, err := c.Read(buf); err != nil {
					return
				}
			}
		}
	}()
	out, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	c, err := New(Options{})
	if err != nil {
		t.Skip(err)
	}
	defer c.Close()
	c.Collect()
	const sent = 1 << 20
	out.Write(make([]byte, sent))
	time.Sleep(300 * time.Millisecond)
	s := c.Collect()
	t.Logf("cost=%v conns=%d ifaces=%d env=%s limits=%q", s.Cost, len(s.Conns), len(s.Ifaces), s.Host.Env, s.Limits)

	want := out.LocalAddr().String()
	var client, server, listener bool
	for _, n := range s.Conns {
		switch {
		case n.Local.String() == want && n.Remote.String() == ln.Addr().String():
			client = true
			if n.TxBytes < sent || n.TxRate <= 0 || n.PID != os.Getpid() || n.Inbound || n.RTT <= 0 {
				t.Errorf("client socket: %+v", n)
			}
		case n.Remote.String() == want:
			server = true
			if n.RxBytes < sent || !n.Inbound {
				t.Errorf("server socket: %+v", n)
			}
		case n.State == "LISTEN" && n.Local.String() == ln.Addr().String():
			listener = true
			if n.SendQ == 0 {
				t.Errorf("listener has no backlog limit: %+v", n)
			}
		}
	}
	if !client || !server || !listener {
		t.Errorf("missing sockets: client=%v server=%v listener=%v", client, server, listener)
	}
	if s.Kernel.Counters["TcpOutSegs"] == 0 || len(s.Routing.Routes) == 0 {
		t.Error("kernel counters or routes empty")
	}
}
