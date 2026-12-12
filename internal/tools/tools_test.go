package tools

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func runTool(t *testing.T, id, target string, limit time.Duration) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	var mu sync.Mutex
	var sb strings.Builder
	for _, tool := range All {
		if tool.ID == id {
			tool.Run(ctx, Env{}, target, func(l Line) { mu.Lock(); sb.WriteString(l.Text + "\n"); mu.Unlock() })
		}
	}
	mu.Lock()
	defer mu.Unlock()
	t.Logf("%s %s\n%s", id, target, sb.String())
	return sb.String()
}

func want(t *testing.T, out string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Errorf("missing %q", p)
		}
	}
}

func closedPort(t *testing.T) string {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestCheckVerdicts(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) }))
	defer ok.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer broken.Close()
	selfSigned := httptest.NewTLSServer(http.NotFoundHandler())
	defer selfSigned.Close()

	want(t, runTool(t, "check", ok.URL, 20*time.Second), "Every step works")
	want(t, runTool(t, "check", broken.URL, 20*time.Second), "server itself is failing with HTTP 503")
	want(t, runTool(t, "check", selfSigned.URL, 20*time.Second), "certificate is the problem")
	want(t, runTool(t, "check", closedPort(t), 20*time.Second), "breaks at TCP", "refused")
	want(t, runTool(t, "check", "no-such-host.invalid", 20*time.Second), "breaks at DNS")
}

func TestExpiredCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour),
		IPAddresses: []net.IP{{127, 0, 0, 1}}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	defer srv.Close()
	want(t, runTool(t, "tls", srv.Listener.Addr().String(), 10*time.Second), "Not trusted", "expired")
}

func TestLocalTools(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.Write([]byte("hello"))
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	want(t, runTool(t, "tcp", addr, 5*time.Second), "Healthy")
	want(t, runTool(t, "http", srv.URL, 5*time.Second), "200 OK", "server producing its answer", "5 bytes")
	_, port, _ := net.SplitHostPort(addr)
	want(t, runTool(t, "ports", "127.0.0.1 "+port, 5*time.Second), "1 open")
	want(t, runTool(t, "route", "127.0.0.1", 5*time.Second), "lo")
	want(t, runTool(t, "monitor", addr, 2500*time.Millisecond), "loss   0%")
}

func TestOutputIsEscaped(t *testing.T) {
	tool := Tool{run: func(_ context.Context, e *Env, _ string) error { e.say(Plain, "evil\x1b[2J\x07"); return nil }}
	tool.Run(context.Background(), Env{}, "", func(l Line) {
		if strings.ContainsAny(l.Text, "\x1b\x07") {
			t.Errorf("unescaped: %q", l.Text)
		}
	})
}

func TestRejectsBadInput(t *testing.T) {
	for _, s := range []string{"", "ftp://x", "http://", "host:99999", "host:abc", "a b", "host:0"} {
		if _, err := parseTarget(s, 443); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"0", "1-5000", "9-1", "x", "70000"} {
		if _, err := parsePorts(s); err == nil {
			t.Errorf("accepted ports %q", s)
		}
	}
	want(t, runTool(t, "lan", "8.8.8.0/24", 2*time.Second), "only subnets this machine is directly connected to")
}

func TestParseTarget(t *testing.T) {
	for in, w := range map[string]target{
		"example.com":         {"", "example.com", "/", 443, false},
		"example.com:80":      {"", "example.com", "/", 80, true},
		"http://h/p?q=1":      {"http", "h", "/p?q=1", 80, true},
		"https://[::1]:8443/": {"https", "::1", "/", 8443, true},
		"::1":                 {"", "::1", "/", 443, false},
		"[::1]:22":            {"", "::1", "/", 22, true},
	} {
		if g, err := parseTarget(in, 443); err != nil || g != w {
			t.Errorf("%s: %+v %v", in, g, err)
		}
	}
}

func TestCandidates(t *testing.T) {
	rc := resolvConf{search: []string{"ns.svc.cluster.local", "svc.cluster.local"}, ndots: 5}
	if g := rc.candidates("api.example.com"); len(g) != 3 || g[2] != "api.example.com." {
		t.Error(g)
	}
	if g := rc.candidates("api.example.com."); !slices.Equal(g, []string{"api.example.com."}) {
		t.Error(g)
	}
	rc.ndots = 1
	if g := rc.candidates("api.example.com"); g[0] != "api.example.com." {
		t.Error(g)
	}
}

// TestQuery uses a local server that truncates over UDP, to prove the TCP
// retry, and that first sends a forged reply which must be ignored.
func TestQuery(t *testing.T) {
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer u.Close()
	l, err := net.Listen("tcp4", u.LocalAddr().String())
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	reply := func(q []byte, id uint16, trunc bool) []byte {
		var m dnsmessage.Message
		m.Unpack(q)
		m.ID += id
		m.Response, m.Truncated = true, trunc
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: 1, TTL: 9}, Body: &dnsmessage.AResource{A: [4]byte{9, 9, 9, byte(id)}}}}
		b, _ := m.Pack()
		return b
	}
	go func() {
		b := make([]byte, 512)
		n, a, err := u.ReadFrom(b)
		if err == nil {
			u.WriteTo(reply(b[:n], 1, false), a) // wrong ID
			u.WriteTo(reply(b[:n], 0, true), a)
		}
	}()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b := make([]byte, 512)
		n, _ := c.Read(b)
		r := reply(b[2:n], 0, false)
		c.Write(append([]byte{byte(len(r) >> 8), byte(len(r))}, r...))
	}()
	a, err := (&Env{}).query(context.Background(), u.LocalAddr().String(), "x.test.", dnsmessage.TypeA)
	if err != nil || len(a.ips) != 1 || a.ips[0] != netip.MustParseAddr("9.9.9.0") {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestExplain(t *testing.T) {
	for e, w := range map[error]string{syscall.ECONNREFUSED: "refused", syscall.ENETUNREACH: "no route", os.ErrDeadlineExceeded: "timed out", errors.New("odd"): "odd"} {
		if g := explain(&net.OpError{Op: "dial", Err: e}); !strings.Contains(g, w) {
			t.Errorf("%v: %s", e, g)
		}
	}
}

// TestInternet runs only when asked, since it needs a working network.
func TestInternet(t *testing.T) {
	if os.Getenv("ERIW_INTERNET") == "" {
		t.Skip("set ERIW_INTERNET=1 to run")
	}
	want(t, runTool(t, "check", "https://example.com", 60*time.Second), "Every step works")
	want(t, runTool(t, "dns", "example.com", 20*time.Second), "NOERROR")
	want(t, runTool(t, "dns", "1.1.1.1 @1.1.1.1", 20*time.Second), "one.one.one.one")
	want(t, runTool(t, "trace", "1.1.1.1", 60*time.Second), "1.1.1.1")
	want(t, runTool(t, "mtu", "1.1.1.1", 60*time.Second), "Path MTU is")
	want(t, runTool(t, "check", "10.255.255.1:81", 60*time.Second), "breaks at")
}
