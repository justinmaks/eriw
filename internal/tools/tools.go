// Package tools holds the active tests a person can run: each takes a target,
// streams lines, and stops when its context ends.
package tools

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/justinmaks/eriw/internal/model"
)

type Kind int

const (
	Plain Kind = iota
	Head
	Good
	Warn
	Bad
	Dim
)

// Line is one line of output. A line with a Key replaces the earlier line that
// had the same Key, which is how live rows update in place.
type Line struct {
	Kind Kind
	Text string
	Key  string
}

type Tool struct {
	ID, Name, About, Example string
	run                      func(context.Context, *Env, string) error
}

var All = []Tool{
	{"check", "Check target", "Walks DNS, route, ping, TCP, TLS, HTTP and MTU, and names the step that breaks.", "https://example.com or db.internal:5432", runCheck},
	{"monitor", "Monitor", "Pings targets every second until stopped. With a port, times TCP connects instead.", "1.1.1.1 example.com:443", runMonitor},
	{"trace", "Trace route", "Shows each router on the way, with timing.", "example.com", runTrace},
	{"mtu", "Path MTU", "Finds the largest packet that gets through unfragmented.", "example.com", runMTU},
	{"dns", "DNS lookup", "Asks every configured resolver, or one you name, and compares.", "example.com  or  example.com MX @1.1.1.1", runDNS},
	{"tcp", "TCP connect", "Connects five times and explains any failure.", "db.internal:5432", runTCP},
	{"tls", "TLS certificate", "Shows protocol, chain, names and expiry.", "example.com:443", runTLS},
	{"http", "HTTP timing", "Breaks one request into DNS, connect, TLS, wait and download.", "https://example.com/health", runHTTP},
	{"ports", "Port check", "Tests common ports on one host you are responsible for, or a range.", "10.0.0.5  or  10.0.0.5 8000-8100", runPorts},
	{"lan", "Local hosts", "Finds hosts on a directly connected subnet.", "blank for the main subnet, or 10.0.0.0/24", runLAN},
	{"route", "Route lookup", "Shows which interface, gateway and source address a target would use.", "10.2.3.4", runRoute},
}

// Env is where a tool runs. NS and PID select another network namespace.
type Env struct {
	NS   string // namespace inode, "" for this process's own
	PID  int
	emit func(Line)
	ns   *os.File
}

// Run executes the tool. It returns once the tool is finished or ctx ends.
func (t Tool) Run(ctx context.Context, env Env, target string, emit func(Line)) {
	env.emit = func(l Line) {
		if ctx.Err() == nil {
			l.Text = model.Clean(l.Text)
			emit(l)
		}
	}
	if err := env.open(); err != nil {
		env.say(Bad, "Cannot enter that network namespace: %v", err)
		return
	}
	defer env.close()
	if err := t.run(ctx, &env, strings.TrimSpace(target)); err != nil && ctx.Err() == nil {
		env.say(Bad, "%v", err)
	}
}

func (e *Env) say(k Kind, f string, a ...any) { e.emit(Line{Kind: k, Text: fmt.Sprintf(f, a...)}) }
func (e *Env) row(key string, k Kind, f string, a ...any) {
	e.emit(Line{Kind: k, Key: key, Text: fmt.Sprintf(f, a...)})
}

// dial opens a connection from the chosen namespace. addr must hold an IP: a
// name would be resolved outside the namespace.
func (e *Env) dial(ctx context.Context, network, addr string, timeout time.Duration) (c net.Conn, err error) {
	if _, perr := netip.ParseAddrPort(addr); perr != nil {
		return nil, perr
	}
	err = e.in(func() error {
		c, err = (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
		return err
	})
	return
}

type target struct {
	scheme, host, path string
	port               int
	explicit           bool // the person named a port or scheme
}

func parseTarget(s string, defPort int) (target, error) {
	if s == "" {
		return target{}, errors.New("enter a target first")
	}
	t := target{port: defPort, path: "/"}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return t, fmt.Errorf("%q is not a valid URL", s)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return t, fmt.Errorf("unsupported scheme %q: use http or https", u.Scheme)
		}
		t.scheme, t.host, t.explicit = u.Scheme, u.Hostname(), true
		t.port = map[string]int{"http": 80, "https": 443}[u.Scheme]
		if u.Port() != "" {
			t.port, _ = strconv.Atoi(u.Port())
		}
		if r := u.RequestURI(); r != "" {
			t.path = r
		}
	} else if h, p, err := net.SplitHostPort(s); err == nil {
		t.host, t.explicit = h, true
		if t.port, err = strconv.Atoi(p); err != nil {
			return t, fmt.Errorf("%q is not a port number", p)
		}
	} else {
		t.host = strings.Trim(s, "[]")
	}
	if t.port < 1 || t.port > 65535 {
		return t, fmt.Errorf("port %d is out of range", t.port)
	}
	if t.host == "" || strings.ContainsAny(t.host, " /\\") {
		return t, fmt.Errorf("%q is not a host name or address", t.host)
	}
	return t, nil
}

func join(ip netip.Addr, port int) string { return netip.AddrPortFrom(ip, uint16(port)).String() }

func ms(d time.Duration) string {
	v := float64(d.Microseconds()) / 1000
	if v < 10 {
		return fmt.Sprintf("%.1f ms", v)
	}
	return fmt.Sprintf("%.0f ms", v)
}

// explain turns a connection error into what it says about the network.
func explain(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused: the host is reachable, but nothing listens on this port (or a firewall rejects it)"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "host unreachable: a router or this machine found no way to the address (often failed ARP)"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network unreachable: there is no route to this address"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset: something accepted the connection and then cut it (a proxy, firewall or crashing service)"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "cannot assign address: local ports to this destination are exhausted"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "blocked by a local firewall rule or policy"
	case errors.As(err, &ne) && ne.Timeout():
		return "timed out with no answer: typical of a firewall or security group dropping packets, or a dead host"
	}
	return err.Error()
}
