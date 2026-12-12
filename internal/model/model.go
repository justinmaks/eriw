// Package model holds the plain data that flows from collectors to the UI,
// the checks and recordings. Nothing here does I/O.
package model

import (
	"net/netip"
	"time"
)

// Snapshot is everything known about the machine's networking at one moment.
type Snapshot struct {
	Time      time.Time
	Elapsed   float64 // seconds since the previous snapshot; 0 for the first
	Host      Host
	Ifaces    []Iface
	Conns     []Conn
	ConnTotal int            // Conns may be trimmed in history; this is not
	States    map[string]int // TCP state -> count, across visible namespaces
	Kernel    Kernel
	Routing   *Routing `json:",omitempty"`
	Workloads []Workload
	Procs     []ProcFD
	Capture   Capture
	Cost      time.Duration // how long collection took
	Limits    []string      // what could not be collected, and why
}

type Host struct {
	Name, OS, Kernel string
	Source           string            // "live" or "pcap"
	Env              string            // "vm", "ec2", "k8s-node", "pod", "container", ""
	Cloud            map[string]string `json:",omitempty"`
	Root             bool
}

type Iface struct {
	// Uplink marks interfaces that count toward machine totals. Bridges, veths
	// and tunnels carry bytes another interface already counted.
	Uplink                                 bool
	Name, Kind, State, MAC, Master, Driver string
	Index, MTU, SpeedMbps                  int
	Addrs                                  []string
	Peer                                   string // workload at the other end of a veth
	RxBytes, TxBytes                       uint64
	RxPackets, TxPackets                   uint64
	RxRate, TxRate, RxPPS, TxPPS           float64 // bytes/s, packets/s
	RxErrs, TxErrs, RxDrops, TxDrops       uint64
	ErrRate, DropRate                      float64            // per second, both directions
	ENA                                    map[string]uint64  `json:",omitempty"`
	ENARate                                map[string]float64 `json:",omitempty"`
}

// Loopback reports whether traffic on the interface never leaves the machine.
func (i Iface) Loopback() bool { return i.Kind == "loopback" }

type Conn struct {
	NS             string `json:",omitempty"` // workload ID; empty for the machine's own namespace
	Proto, State   string
	Local, Remote  netip.AddrPort
	NAT            string `json:",omitempty"` // real destination when conntrack rewrote it
	Inbound        bool
	PID            int
	Proc, Workload string
	UID            uint32
	Inode          uint32
	RxBytes        uint64
	TxBytes        uint64
	RxRate, TxRate float64
	RTT, MinRTT    float64 // milliseconds
	RTTVar         float64
	Retrans        uint32 // lifetime
	RetransNew     uint32 // since the previous snapshot
	OOO            uint32
	Cwnd, MSS      uint32
	PMTU, RTO      uint32
	RecvQ, SendQ   uint32 // for listeners: backlog used, backlog limit
	BusyUS         uint64
	RwndLimUS      uint64
	SndbufLimUS    uint64
	DeliveryRate   uint64
	IdleMS         uint32
	HasInfo        bool
}

// Key identifies a connection across snapshots.
type Key struct {
	NS, Proto     string
	Local, Remote netip.AddrPort
}

func (c *Conn) Key() Key { return Key{c.NS, c.Proto, c.Local, c.Remote} }

// Owner is the best available name for who holds the socket.
func (c *Conn) Owner() string {
	switch {
	case c.Workload != "" && c.Proc != "":
		return c.Workload + "/" + c.Proc
	case c.Workload != "":
		return c.Workload
	case c.Proc != "":
		return c.Proc
	}
	return "?"
}

type Kernel struct {
	Counters                map[string]uint64  // nstat names, e.g. TcpRetransSegs
	Rates                   map[string]float64 // per second, non-zero only
	Sysctl                  map[string]string
	ConntrackCount          uint64
	ConntrackMax            uint64
	ConntrackDrop           uint64
	ConntrackDropRate       float64
	SoftnetDropRate         float64
	SoftnetSqueezeRate      float64
	TCPMemPages             uint64
	TCPMemHigh              uint64
	TCPOrphans, TCPTimeWait uint64
	UDPInUse                uint64
}

type Routing struct {
	Routes    []Route
	Neighs    []Neigh
	Resolvers []string
	Search    []string
	Options   []string
}

type Route struct {
	Dst, Via, Dev, Src, Proto string
	Metric                    int
	V6                        bool
}

func (r Route) Default() bool { return r.Dst == "default" }

type Neigh struct{ IP, MAC, Dev, State string }

type Workload struct {
	ID, Name, Kind        string // Kind: host, pod, container, netns
	Namespace, Pod        string
	Containers            []string
	PID, Conns, Listen    int
	IPs                   []string
	RxRate, TxRate        float64
	RetransRate, DropRate float64
	Resets                float64
	// Rates holds the NSCounters of this namespace. The kernel counts TCP and
	// UDP events per network namespace, so Kernel.Rates misses all of these.
	Rates map[string]float64 `json:",omitempty"`
}

// NSCounters are the counters the checks need from every namespace.
var NSCounters = []string{"TcpOutSegs", "TcpRetransSegs", "TcpExtTCPSynRetrans", "TcpExtListenOverflows", "TcpExtListenDrops", "TcpAttemptFails",
	"TcpActiveOpens", "TcpPassiveOpens", "UdpRcvbufErrors", "UdpSndbufErrors", "IpFragFails", "IpReasmFails", "TcpExtSyncookiesSent"}

// ProcFD is file-descriptor use for a process that holds sockets.
type ProcFD struct {
	PID, Open, Limit int
	Name             string
}

// Capture holds only what arrived since the previous snapshot.
type Capture struct {
	On      bool
	Iface   string
	Err     string `json:",omitempty"`
	Seen    uint64 // packets this interval
	Dropped uint64 // packets the kernel could not hand us this interval
	Flows   []CapFlow
	Packets []Packet
	DNS     []DNSEvent
	TLS     []TLSEvent
	HTTP    []HTTPEvent
	Names   map[string]string `json:",omitempty"` // IP -> name learned from DNS or SNI
}

// CapFlow is traffic measured by capture. It is the only source of byte counts
// for UDP, because the kernel keeps none per socket.
type CapFlow struct {
	Proto            string
	Local, Remote    netip.AddrPort
	RxBytes, TxBytes uint64
	Packets          uint64
}

type Packet struct {
	Time     time.Time
	Iface    string
	Out      bool
	Proto    string
	Src, Dst netip.AddrPort
	Len      int
	Info     string
	Bad      bool // reset, ICMP error
}

type DNSEvent struct {
	Time           time.Time
	Client, Server string
	Name, Type     string
	RCode          string // "TIMEOUT" when no answer arrived
	Answers        []string
	MS             float64
}

type TLSEvent struct {
	Time               time.Time
	Client, Server     string
	SNI, ALPN, Version string
	MS                 float64 // ClientHello to ServerHello; 0 if unseen
	Alert              string
}

type HTTPEvent struct {
	Time               time.Time
	Client, Server     string
	Method, Host, Path string
	Status             int
	MS                 float64
}

// Rate is events per second for one of the NSCounters, over all namespaces.
func (s *Snapshot) Rate(counter string) float64 {
	r := s.Kernel.Rates[counter]
	for i := range s.Workloads {
		r += s.Workloads[i].Rates[counter]
	}
	return r
}
