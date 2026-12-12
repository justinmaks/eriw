//go:build linux

package collect

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/safchain/ethtool"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/justinmaks/eriw/internal/model"
)

const (
	procEvery   = 3 * time.Second
	slowEvery   = 5 * time.Second
	maxRoutes   = 500
	maxNATTable = 100_000
	maxNetns    = 500
)

type nsHandle struct {
	h    *netlink.Handle
	pid  int
	prev map[string]uint64
	dev  devCounters
	at   time.Time
}

type linuxCollector struct {
	self     *netlink.Handle
	selfNS   uint64
	ns       map[uint64]*nsHandle
	res      *resolver
	eth      *ethtool.Ethtool
	track    tracker
	procs    *procTable
	procsAt  time.Time
	slowAt   time.Time
	routing  *model.Routing
	sysctl   map[string]string
	nat      map[model.Key]string
	natErr   string
	nsErr    string
	host     model.Host
	cloud    chan map[string]string
	counters struct{ conntrack, softDrop, softSqueeze uint64 }
	primed   bool
}

func New(o Options) (Collector, error) {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE, unix.NETLINK_INET_DIAG)
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	c := &linuxCollector{self: h, selfNS: nsInode("/proc/self/ns/net"), ns: map[uint64]*nsHandle{},
		res: newResolver(o.K8sAPI), cloud: make(chan map[string]string, 1)}
	c.eth, _ = ethtool.NewEthtool()
	name, _ := os.Hostname()
	c.host = model.Host{Name: name, OS: "linux", Source: "live", Root: os.Geteuid() == 0,
		Kernel: strings.TrimSpace(read("/proc/sys/kernel/osrelease"))}
	if onEC2() {
		c.host.Env = "ec2"
		go func() { c.cloud <- ec2Metadata("http://169.254.169.254") }()
	}
	return c, nil
}

func (c *linuxCollector) Close() {
	c.res.stop()
	c.self.Close()
	for _, n := range c.ns {
		n.h.Close()
	}
	if c.eth != nil {
		c.eth.Close()
	}
}

func (c *linuxCollector) Collect() *model.Snapshot {
	start := time.Now()
	s := &model.Snapshot{Time: start, Elapsed: c.track.elapsed(start)}
	if start.Sub(c.procsAt) >= procEvery {
		c.procs, c.procsAt = scanProcs(), start
		c.syncNamespaces()
	}
	if start.Sub(c.slowAt) >= slowEvery {
		c.slowAt = start
		c.routing, c.sysctl = c.readRouting(), readSysctls()
		c.readNAT()
	}
	select {
	case c.host.Cloud = <-c.cloud:
	default:
	}
	c.host.Env = c.env()
	s.Host, s.Routing, s.Procs = c.host, c.routing, c.procs.fds

	s.Ifaces = c.readIfaces(s)
	s.Kernel = c.readKernel(s.Elapsed)
	c.readConns(s)
	c.track.finish(s)
	c.summarise(s)

	if c.procs.hidden > 0 {
		s.Limits = append(s.Limits, fmt.Sprintf("%d processes belong to other users: their sockets show without a name (run as root)", c.procs.hidden))
	}
	if c.nsErr != "" {
		s.Limits = append(s.Limits, c.nsErr)
	}
	if c.natErr != "" {
		s.Limits = append(s.Limits, c.natErr)
	}
	c.primed = true
	s.Cost = time.Since(start)
	return s
}

func (c *linuxCollector) env() string {
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	switch {
	case c.procs.kubelet:
		return "k8s-node"
	case os.Getenv("KUBERNETES_SERVICE_HOST") != "":
		return "pod"
	case (exists("/.dockerenv") || exists("/run/.containerenv")) && !onHostNet():
		return "container"
	case onEC2():
		return "ec2"
	}
	return "host"
}

// onHostNet recognises a container started with the host's PID and network
// namespaces, which sees the machine and not itself. Only the machine's own PID
// namespace has the kernel's thread daemon as process 2.
func onHostNet() bool {
	comm, _ := os.ReadFile("/proc/2/comm")
	first, err1 := os.Readlink("/proc/1/ns/net")
	self, err2 := os.Readlink("/proc/self/ns/net")
	return strings.TrimSpace(string(comm)) == "kthreadd" && err1 == nil && err2 == nil && first == self
}

// syncNamespaces opens a netlink handle in each network namespace that has a
// process and drops the ones that are gone. A handle keeps its namespace alive,
// so closing promptly matters.
func (c *linuxCollector) syncNamespaces() {
	c.nsErr = ""
	for ino, n := range c.ns {
		if c.procs.netns[ino] == nil {
			n.h.Close()
			delete(c.ns, ino)
		}
	}
	denied, skipped := 0, 0
	for ino, p := range c.procs.netns {
		if ino == c.selfNS {
			continue
		}
		if n := c.ns[ino]; n != nil {
			n.pid = p.pid
			continue
		}
		if len(c.ns) >= maxNetns {
			skipped++
			continue
		}
		fd, err := netns.GetFromPid(p.pid)
		if err != nil {
			continue
		}
		// The PID may have been reused since the scan; only trust a matching inode.
		var st unix.Stat_t
		if unix.Fstat(int(fd), &st) != nil || st.Ino != ino {
			fd.Close()
			continue
		}
		h, err := netlink.NewHandleAt(fd, unix.NETLINK_ROUTE, unix.NETLINK_INET_DIAG)
		fd.Close()
		if err != nil {
			denied++
			continue
		}
		c.ns[ino] = &nsHandle{h: h, pid: p.pid}
	}
	if denied > 0 {
		c.nsErr = fmt.Sprintf("%d other network namespaces could not be opened (needs root / CAP_SYS_ADMIN)", denied)
	} else if skipped > 0 {
		c.nsErr = fmt.Sprintf("%d network namespaces skipped: only the first %d are read", skipped, maxNetns)
	}
}

// label names the workload a process belongs to; "" for plain host processes.
func (c *linuxCollector) label(p *proc) (string, container) {
	if p == nil || (p.container == "" && p.podUID == "") {
		return "", container{}
	}
	ct, ok := c.res.lookup(p.container, p.podUID)
	switch {
	case ok && ct.pod != "":
		return ct.namespace + "/" + ct.pod, ct
	case ok && ct.name != "":
		return ct.name, ct
	case p.container != "":
		return p.container[:12], ct
	}
	return "pod:" + p.podUID[:8], ct
}

func nsID(ino uint64) string { return strconv.FormatUint(ino, 10) }

func (c *linuxCollector) readConns(s *model.Snapshot) {
	if err := c.appendConns(s, c.self, 0); err != nil {
		s.Limits = append(s.Limits, "socket list unavailable: "+err.Error())
	}
	for ino, n := range c.ns {
		_ = c.appendConns(s, n.h, ino) // a namespace can vanish mid-read
	}
	for i := range s.Conns {
		k := s.Conns[i].Key()
		k.NS = "" // NAT is recorded in the machine's namespace, whoever owns the socket
		s.Conns[i].NAT = c.nat[k]
	}
}

var tcpStates = [...]string{"?", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2",
	"TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "SYN_RECV"}

func (c *linuxCollector) appendConns(s *model.Snapshot, h *netlink.Handle, ino uint64) error {
	id, nsName := "", ""
	if ino != 0 {
		id = nsID(ino)
		nsName, _ = c.label(c.procs.netns[ino])
	}
	add := func(k *netlink.Socket, proto string) *model.Conn {
		s.Conns = append(s.Conns, model.Conn{NS: id, Proto: proto, UID: k.UID, Inode: k.INode, Workload: nsName,
			Local: addrPort(k.ID.Source, k.ID.SourcePort), Remote: addrPort(k.ID.Destination, k.ID.DestinationPort),
			RecvQ: k.RQueue, SendQ: k.WQueue})
		n := &s.Conns[len(s.Conns)-1]
		if p := c.procs.sockets[k.INode]; p != nil && k.INode != 0 {
			n.PID, n.Proc = p.pid, p.name
			if l, _ := c.label(p); l != "" {
				n.Workload = l
			}
		}
		return n
	}
	var firstErr error
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		tcp, err := h.SocketDiagTCPInfo(fam)
		// An interrupted dump is still mostly right, and the next one is a second away.
		if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
			if fam == unix.AF_INET {
				firstErr = err
			}
			continue
		}
		for _, r := range tcp {
			n := add(r.InetDiagMsg, "tcp")
			n.State = "?"
			if st := int(r.InetDiagMsg.State); st < len(tcpStates) {
				n.State = tcpStates[st]
			}
			if i := r.TCPInfo; i != nil && n.State != "LISTEN" {
				n.HasInfo = true
				n.RxBytes, n.TxBytes = i.Bytes_received, i.Bytes_acked
				n.RTT, n.RTTVar, n.MinRTT = float64(i.Rtt)/1000, float64(i.Rttvar)/1000, float64(i.Min_rtt)/1000
				if i.Min_rtt == ^uint32(0) {
					n.MinRTT = 0 // the kernel's "no sample yet"
				}
				n.Retrans, n.OOO = i.Total_retrans, i.Rcv_ooopack
				n.Cwnd, n.MSS, n.PMTU, n.RTO = i.Snd_cwnd, i.Snd_mss, i.Pmtu, i.Rto/1000
				n.BusyUS, n.RwndLimUS, n.SndbufLimUS = i.Busy_time, i.Rwnd_limited, i.Sndbuf_limited
				n.DeliveryRate = i.Delivery_rate
				n.IdleMS = min(i.Last_data_sent, i.Last_data_recv)
			}
		}
		udp, err := h.SocketDiagUDPInfo(fam)
		if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
			continue // udp_diag may not be loaded; TCP is still useful
		}
		for _, r := range udp {
			n := add(r.InetDiagMsg, "udp")
			n.State = "BOUND"
			if n.Remote.Port() != 0 {
				n.State = "CONNECTED"
			}
		}
	}
	return firstErr
}

func (c *linuxCollector) readIfaces(s *model.Snapshot) []model.Iface {
	links, err := c.self.LinkList()
	if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
		s.Limits = append(s.Limits, "interfaces unavailable: "+err.Error())
		return nil
	}
	byIndex := map[int]netlink.Link{}
	for _, l := range links {
		byIndex[l.Attrs().Index] = l
	}
	addrs := map[int][]string{}
	if list, err := c.self.AddrList(nil, unix.AF_UNSPEC); err == nil {
		for _, a := range list {
			addrs[a.LinkIndex] = append(addrs[a.LinkIndex], a.IPNet.String())
		}
	}
	// A veth's other end carries our interface index as its parent.
	peers := map[int]string{}
	for ino, n := range c.ns {
		if _, err := os.Stat("/proc/" + strconv.Itoa(n.pid)); err != nil {
			continue
		}
		if ll, err := n.h.LinkList(); err == nil {
			name, _ := c.label(c.procs.netns[ino])
			for _, l := range ll {
				if l.Type() == "veth" && name != "" {
					peers[l.Attrs().ParentIndex] = name
				}
			}
		}
	}
	var out []model.Iface
	physical := false
	for _, l := range links {
		a := l.Attrs()
		f := model.Iface{Name: model.Clean(a.Name), Kind: l.Type(), Index: a.Index, MTU: a.MTU, MAC: a.HardwareAddr.String(),
			State: a.OperState.String(), Addrs: addrs[a.Index]}
		if a.Flags&net.FlagLoopback != 0 {
			f.Kind = "loopback"
		}
		if f.State == "unknown" && a.Flags&net.FlagUp != 0 {
			f.State = "up" // loopback, tunnels and some virtual NICs never report a state
		}
		f.Uplink = f.Kind == "device" || f.Kind == "bond"
		if m := byIndex[a.MasterIndex]; m != nil {
			f.Master = m.Attrs().Name
			if m.Type() == "bond" {
				f.Uplink = false // the bond itself is counted
			}
		}
		if f.Kind == "veth" {
			f.Peer = peers[a.Index]
		}
		if f.Uplink {
			physical = true
		}
		if f.Kind == "device" {
			dir := "/sys/class/net/" + filepath.Base(a.Name)
			if v, err := strconv.Atoi(strings.TrimSpace(read(dir + "/speed"))); err == nil && v > 0 {
				f.SpeedMbps = v
			}
			if d, err := os.Readlink(dir + "/device/driver"); err == nil {
				f.Driver = filepath.Base(d)
			}
			if f.Driver == "ena" && c.eth != nil {
				if st, err := c.eth.Stats(a.Name); err == nil {
					f.ENA = map[string]uint64{}
					for k, v := range st {
						if strings.Contains(k, "_allowance_") {
							f.ENA[k] = v
						}
					}
				}
			}
		}
		if st := a.Statistics; st != nil {
			f.RxBytes, f.TxBytes, f.RxPackets, f.TxPackets = st.RxBytes, st.TxBytes, st.RxPackets, st.TxPackets
			f.RxErrs, f.TxErrs, f.RxDrops, f.TxDrops = st.RxErrors, st.TxErrors, st.RxDropped, st.TxDropped
		}
		out = append(out, f)
	}
	if !physical {
		// Inside a container the way out is a veth, macvlan or similar.
		for i := range out {
			out[i].Uplink = out[i].Master == "" && (out[i].Kind == "veth" || out[i].Kind == "macvlan" || out[i].Kind == "ipvlan" || out[i].Kind == "netkit")
		}
	}
	return out
}

var sysctls = []string{
	"net/core/somaxconn", "net/core/netdev_max_backlog", "net/core/rmem_max", "net/core/wmem_max", "net/core/default_qdisc",
	"net/ipv4/ip_forward", "net/ipv4/ip_local_port_range", "net/ipv4/tcp_tw_reuse", "net/ipv4/tcp_fin_timeout",
	"net/ipv4/tcp_max_syn_backlog", "net/ipv4/tcp_syncookies", "net/ipv4/tcp_congestion_control",
	"net/ipv4/tcp_keepalive_time", "net/ipv4/tcp_mtu_probing", "net/ipv4/tcp_rmem", "net/ipv4/tcp_wmem", "net/ipv4/tcp_mem",
	"net/ipv4/tcp_slow_start_after_idle", "net/ipv4/tcp_max_tw_buckets", "net/ipv4/conf/all/rp_filter",
	"net/ipv4/neigh/default/gc_thresh3", "net/netfilter/nf_conntrack_max",
	"net/netfilter/nf_conntrack_tcp_timeout_established", "net/ipv6/conf/all/disable_ipv6",
}

func readSysctls() map[string]string {
	out := map[string]string{}
	for _, k := range sysctls {
		if b, err := os.ReadFile("/proc/sys/" + k); err == nil {
			out[strings.ReplaceAll(k, "/", ".")] = strings.Join(strings.Fields(string(b)), " ")
		}
	}
	return out
}

func readUint(path string) uint64 {
	v, _ := strconv.ParseUint(strings.TrimSpace(read(path)), 10, 64)
	return v
}

func (c *linuxCollector) readKernel(secs float64) model.Kernel {
	k := model.Kernel{Counters: map[string]uint64{}, Sysctl: c.sysctl}
	parseNstat(read("/proc/net/snmp"), k.Counters)
	parseNstat(read("/proc/net/netstat"), k.Counters)
	parseSnmp6(read("/proc/net/snmp6"), k.Counters)
	k.ConntrackCount = readUint("/proc/sys/net/netfilter/nf_conntrack_count")
	k.ConntrackMax = readUint("/proc/sys/net/netfilter/nf_conntrack_max")
	k.ConntrackDrop = parseConntrackStat(read("/proc/net/stat/nf_conntrack"))
	drop, squeeze := parseSoftnet(read("/proc/net/softnet_stat"))
	if c.primed {
		k.ConntrackDropRate = rate(k.ConntrackDrop, c.counters.conntrack, secs)
		k.SoftnetDropRate = rate(drop, c.counters.softDrop, secs)
		k.SoftnetSqueezeRate = rate(squeeze, c.counters.softSqueeze, secs)
	}
	c.counters.conntrack, c.counters.softDrop, c.counters.softSqueeze = k.ConntrackDrop, drop, squeeze
	ss := parseSockstat(read("/proc/net/sockstat"))
	k.TCPMemPages, k.TCPOrphans, k.TCPTimeWait, k.UDPInUse = ss["TCP.mem"], ss["TCP.orphan"], ss["TCP.tw"], ss["UDP.inuse"]
	if f := strings.Fields(c.sysctl["net.ipv4.tcp_mem"]); len(f) == 3 {
		k.TCPMemHigh, _ = strconv.ParseUint(f[2], 10, 64)
	}
	return k
}

var neighStates = map[int]string{unix.NUD_INCOMPLETE: "INCOMPLETE", unix.NUD_REACHABLE: "REACHABLE", unix.NUD_STALE: "STALE",
	unix.NUD_DELAY: "DELAY", unix.NUD_PROBE: "PROBE", unix.NUD_FAILED: "FAILED", unix.NUD_PERMANENT: "PERMANENT"}

func (c *linuxCollector) readRouting() *model.Routing {
	r := &model.Routing{}
	dev := map[int]string{}
	if ll, err := c.self.LinkList(); err == nil {
		for _, l := range ll {
			dev[l.Attrs().Index] = l.Attrs().Name
		}
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, _ := c.self.RouteList(nil, fam)
		for _, x := range routes {
			if len(r.Routes) >= maxRoutes {
				break
			}
			hops := []model.Route{{Dev: dev[x.LinkIndex]}}
			if x.Gw != nil {
				hops[0].Via = x.Gw.String()
			}
			if len(x.MultiPath) > 0 {
				hops = nil
				for _, m := range x.MultiPath {
					h := model.Route{Dev: dev[m.LinkIndex]}
					if m.Gw != nil {
						h.Via = m.Gw.String()
					}
					hops = append(hops, h)
				}
			}
			for _, h := range hops {
				h.Dst, h.Metric, h.V6, h.Proto = "default", x.Priority, fam == netlink.FAMILY_V6, x.Protocol.String()
				if x.Dst != nil {
					if ones, _ := x.Dst.Mask.Size(); ones > 0 {
						h.Dst = x.Dst.String()
					}
				}
				if x.Src != nil {
					h.Src = x.Src.String()
				}
				r.Routes = append(r.Routes, h)
			}
		}
		neighs, _ := c.self.NeighList(0, fam)
		for _, n := range neighs {
			if n.State&unix.NUD_NOARP == 0 {
				r.Neighs = append(r.Neighs, model.Neigh{IP: n.IP.String(), MAC: n.HardwareAddr.String(), Dev: dev[n.LinkIndex], State: neighStates[n.State]})
			}
		}
	}
	r.Resolvers, r.Search, r.Options = parseResolv(read("/etc/resolv.conf"))
	if len(r.Resolvers) > 0 && r.Resolvers[0] == "127.0.0.53" {
		up, _, _ := parseResolv(read("/run/systemd/resolve/resolv.conf"))
		for _, u := range up {
			r.Options = append(r.Options, "upstream:"+u)
		}
	}
	return r
}

// readNAT maps each connection's original tuple to the address conntrack really
// sends it to: for a Kubernetes service IP, the backend pod.
func (c *linuxCollector) readNAT() {
	c.nat, c.natErr = nil, ""
	count := readUint("/proc/sys/net/netfilter/nf_conntrack_count")
	if count == 0 {
		return
	}
	if count > maxNATTable {
		c.natErr = fmt.Sprintf("NAT translation skipped: %d conntrack entries is too many to read every few seconds", count)
		return
	}
	c.nat = map[model.Key]string{}
	for _, fam := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, fam)
		if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
			c.natErr = "NAT translation unavailable (needs root / CAP_NET_ADMIN)"
			return
		}
		for _, f := range flows {
			proto := map[uint8]string{6: "tcp", 17: "udp"}[f.Forward.Protocol]
			if proto == "" || (f.Forward.DstIP.Equal(f.Reverse.SrcIP) && f.Forward.DstPort == f.Reverse.SrcPort) {
				continue
			}
			k := model.Key{Proto: proto, Local: addrPort(f.Forward.SrcIP, f.Forward.SrcPort), Remote: addrPort(f.Forward.DstIP, f.Forward.DstPort)}
			c.nat[k] = addrPort(f.Reverse.SrcIP, f.Reverse.SrcPort).String()
		}
	}
}

// summarise builds one row per network namespace, plus one per container that
// shares the machine's namespace (hostNetwork pods).
func (c *linuxCollector) summarise(s *model.Snapshot) {
	byID := map[string]*model.Workload{}
	get := func(id string) *model.Workload {
		if byID[id] == nil {
			byID[id] = &model.Workload{ID: id}
		}
		return byID[id]
	}
	host := get("")
	host.Name, host.Kind, host.PID = "this machine", "host", os.Getpid()
	if c.host.Env == "pod" || c.host.Env == "container" {
		host.Name = "this " + c.host.Env
	}
	for _, f := range s.Ifaces {
		if f.Uplink {
			host.RxRate += f.RxRate
			host.TxRate += f.TxRate
			host.DropRate += f.DropRate
		}
	}
	host.RetransRate, host.Resets = s.Kernel.Rates["TcpRetransSegs"], s.Kernel.Rates["TcpOutRsts"]
	for ino, n := range c.ns {
		w := get(nsID(ino))
		p := c.procs.netns[ino]
		if p == nil {
			delete(byID, nsID(ino))
			continue
		}
		name, ct := c.label(p)
		w.Name, w.PID, w.Kind, w.Namespace, w.Pod = name, n.pid, "container", ct.namespace, ct.pod
		if ct.pod != "" {
			w.Kind = "pod"
		} else if name == "" {
			w.Name, w.Kind = p.name, "netns"
		}
		base := "/proc/" + strconv.Itoa(n.pid) + "/net/"
		dev, ctr := parseNetDev(read(base+"dev")), map[string]uint64{}
		parseNstat(read(base+"snmp"), ctr)
		parseNstat(read(base+"netstat"), ctr)
		if n.prev != nil {
			secs := s.Time.Sub(n.at).Seconds()
			w.RxRate, w.TxRate = rate(dev.rxBytes, n.dev.rxBytes, secs), rate(dev.txBytes, n.dev.txBytes, secs)
			w.DropRate = rate(dev.rxDrop+dev.txDrop, n.dev.rxDrop+n.dev.txDrop, secs)
			w.RetransRate = rate(ctr["TcpRetransSegs"], n.prev["TcpRetransSegs"], secs)
			w.Resets = rate(ctr["TcpOutRsts"], n.prev["TcpOutRsts"], secs)
			w.Rates = map[string]float64{}
			for _, k := range model.NSCounters {
				if r := rate(ctr[k], n.prev[k], secs); r > 0 {
					w.Rates[k] = r
				}
			}
		}
		n.dev, n.prev, n.at = dev, ctr, s.Time
		if addrs, err := n.h.AddrList(nil, unix.AF_UNSPEC); err == nil {
			for _, a := range addrs {
				if a.IP.IsGlobalUnicast() {
					w.IPs = append(w.IPs, a.IP.String())
				}
			}
		}
	}
	for i := range s.Conns {
		n := &s.Conns[i]
		ws := []*model.Workload{}
		if w := byID[n.NS]; w != nil {
			ws = append(ws, w)
		}
		if n.NS == "" && n.Workload != "" {
			w := get("host:" + n.Workload)
			w.Name, w.Kind, w.PID = n.Workload, "hostnet", n.PID
			w.RxRate += n.RxRate
			w.TxRate += n.TxRate
			ws = append(ws, w)
		}
		for _, w := range ws {
			if n.State == "LISTEN" {
				w.Listen++
			} else {
				w.Conns++
			}
		}
	}
	for _, w := range byID {
		s.Workloads = append(s.Workloads, *w)
	}
	sort.Slice(s.Workloads, func(i, j int) bool { return s.Workloads[i].ID < s.Workloads[j].ID })

	names := c.res.names()
	if len(names) > 0 {
		s.Capture.Names = map[string]string{}
		for i := range s.Conns {
			for _, a := range []netip.Addr{s.Conns[i].Remote.Addr(), s.Conns[i].Local.Addr()} {
				if n, ok := names[a.String()]; ok {
					s.Capture.Names[a.String()] = n
				}
			}
			if h, _, err := net.SplitHostPort(s.Conns[i].NAT); err == nil && names[h] != "" {
				s.Capture.Names[h] = names[h]
			}
		}
	}
	for _, w := range s.Workloads {
		if w.Kind == "pod" || w.Kind == "container" {
			for _, ip := range w.IPs {
				if s.Capture.Names == nil {
					s.Capture.Names = map[string]string{}
				}
				s.Capture.Names[ip] = w.Name
			}
		}
	}
}
