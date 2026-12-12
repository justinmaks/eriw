//go:build darwin

package collect

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/justinmaks/eriw/internal/model"
)

// darwinCollector reads the tools that ship with macOS. They cost more than
// netlink, so slow-moving data is refreshed less often.
type darwinCollector struct {
	track   tracker
	slowAt  time.Time
	routing *model.Routing
	sysctl  map[string]string
	host    model.Host
}

func New(Options) (Collector, error) {
	name, _ := os.Hostname()
	return &darwinCollector{host: model.Host{Name: name, OS: "darwin", Source: "live", Env: "host",
		Root: os.Geteuid() == 0, Kernel: strings.TrimSpace(run("/usr/bin/sw_vers", "-productVersion"))}}, nil
}

func (c *darwinCollector) Close() {}

// run uses absolute paths so that a root session never trusts PATH.
func run(path string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, path, args...).Output()
	return string(out)
}

func (c *darwinCollector) Collect() *model.Snapshot {
	start := time.Now()
	s := &model.Snapshot{Time: start, Elapsed: c.track.elapsed(start), Host: c.host}
	var sockets, top, ifs, tcp, udp string
	var wg sync.WaitGroup
	for dst, cmd := range map[*string][]string{
		&sockets: {"/usr/sbin/netstat", "-anW"},
		&top:     {"/usr/bin/nettop", "-x", "-n", "-L", "1"},
		&ifs:     {"/usr/sbin/netstat", "-ibnd"},
		&tcp:     {"/usr/sbin/netstat", "-s", "-p", "tcp"},
		&udp:     {"/usr/sbin/netstat", "-s", "-p", "udp"},
	} {
		wg.Go(func() { *dst = run(cmd[0], cmd[1:]...) })
	}
	wg.Wait()
	if start.Sub(c.slowAt) >= 10*time.Second {
		c.slowAt = start
		c.readSlow()
	}
	s.Routing = c.routing
	s.Kernel = model.Kernel{Counters: map[string]uint64{}, Sysctl: c.sysctl}
	parseMacStats(tcp, s.Kernel.Counters)
	parseMacStats(udp, s.Kernel.Counters)
	if hiddenMacStats(s.Kernel.Counters) {
		clear(s.Kernel.Counters)
		s.Limits = append(s.Limits, "macOS hides its TCP and UDP counters from this user: checks that need them cannot run (run as root)")
	}

	flows := parseNettop(top)
	s.Conns = parseMacNetstat(sockets)
	for i := range s.Conns {
		n := &s.Conns[i]
		if f, ok := flows[n.Key()]; ok {
			n.PID, n.Proc, n.RxBytes, n.TxBytes, n.RTT, n.HasInfo = f.pid, f.proc, f.rx, f.tx, f.rtt, true
			n.Retrans = uint32(f.retransBytes / 1448) // nettop reports bytes; assume full segments
		}
	}
	if len(flows) == 0 {
		s.Limits = append(s.Limits, "nettop returned nothing: no process names or per-connection rates")
	}

	stats := parseMacIfaces(ifs)
	list, _ := net.Interfaces()
	for _, l := range list {
		f := stats[l.Name]
		f.Name, f.Index, f.MTU, f.MAC, f.Kind, f.State = l.Name, l.Index, l.MTU, l.HardwareAddr.String(), "virtual", "down"
		if l.Flags&net.FlagRunning != 0 {
			f.State = "up"
		}
		if l.Flags&net.FlagLoopback != 0 {
			f.Kind = "loopback"
		} else if strings.HasPrefix(l.Name, "en") {
			f.Kind, f.Uplink = "device", true
		}
		addrs, _ := l.Addrs()
		for _, a := range addrs {
			f.Addrs = append(f.Addrs, a.String())
		}
		s.Ifaces = append(s.Ifaces, f)
	}
	c.track.finish(s)
	s.Workloads = []model.Workload{{Name: "this machine", Kind: "host", PID: os.Getpid(), Conns: s.ConnTotal - s.States["LISTEN"], Listen: s.States["LISTEN"]}}
	s.Cost = time.Since(start)
	return s
}

func (c *darwinCollector) readSlow() {
	r := &model.Routing{Neighs: parseMacArp(run("/usr/sbin/arp", "-an"))}
	r.Routes = append(parseMacRoutes(run("/usr/sbin/netstat", "-rn", "-f", "inet"), false),
		parseMacRoutes(run("/usr/sbin/netstat", "-rn", "-f", "inet6"), true)...)
	b, _ := os.ReadFile("/etc/resolv.conf")
	r.Resolvers, r.Search, r.Options = parseResolv(string(b))
	c.routing = r
	c.sysctl = map[string]string{}
	for _, l := range strings.Split(run("/usr/sbin/sysctl", "kern.ipc.somaxconn", "net.inet.tcp.msl", "net.inet.ip.forwarding",
		"net.inet.ip.portrange.first", "net.inet.ip.portrange.last", "net.inet.tcp.cc_algorithm"), "\n") {
		if k, v, ok := strings.Cut(l, ": "); ok {
			c.sysctl[k] = v
		}
	}
	if lo, hi := c.sysctl["net.inet.ip.portrange.first"], c.sysctl["net.inet.ip.portrange.last"]; lo != "" && hi != "" {
		c.sysctl["net.ipv4.ip_local_port_range"] = lo + " " + hi
	}
}
