package collect

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/justinmaks/eriw/internal/model"
)

func TestCgroup(t *testing.T) {
	id := strings.Repeat("ab", 32)
	for text, want := range map[string][2]string{
		"0::/system.slice/docker-" + id + ".scope": {id, ""},
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_1234_1234_1234_123456789abc.slice/cri-containerd-" + id + ".scope": {id, "12345678-1234-1234-1234-123456789abc"},
		"4:memory:/kubepods/besteffort/pod12345678-1234-1234-1234-123456789abc/" + id:                                                                  {id, "12345678-1234-1234-1234-123456789abc"},
		"0::/user.slice/user-1000.slice/session-2.scope":                                                                                               {"", ""},
	} {
		if c, p := parseCgroup(text); c != want[0] || p != want[1] {
			t.Errorf("%s: %q %q", text, c, p)
		}
	}
}

func TestContainerLog(t *testing.T) {
	id := strings.Repeat("0f", 32)
	pod, ns, c, got, ok := parseContainerLog("web-7d9-x2_shop_side-car-" + id + ".log")
	if !ok || pod != "web-7d9-x2" || ns != "shop" || c != "side-car" || got != id {
		t.Error(pod, ns, c, got, ok)
	}
	if _, _, _, _, ok := parseContainerLog("garbage.log"); ok {
		t.Error("accepted garbage")
	}
}

func TestNstatSkipsNegative(t *testing.T) {
	m := map[string]uint64{}
	parseNstat("Tcp: MaxConn OutSegs\nTcp: -1 42\n", m)
	if _, has := m["TcpMaxConn"]; has || m["TcpOutSegs"] != 42 {
		t.Error(m)
	}
}

func TestConntrackStat(t *testing.T) {
	if n := parseConntrackStat("entries insert_failed drop early_drop\n10 a 1 0\n10 1 0 2\n"); n != 14 {
		t.Error(n)
	}
}

func TestMac(t *testing.T) {
	cs := parseMacNetstat(`Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      5  192.168.1.5.51234      17.57.144.1.5223       ESTABLISHED
tcp46      0      0  *.8080                 *.*                    LISTEN
tcp6       0      0  fe80::1%lo0.1024       fe80::2%lo0.1025       FIN_WAIT_2
udp4       0      0  *.5353                 *.*
`)
	if len(cs) != 4 || cs[0].SendQ != 5 || cs[1].State != "LISTEN" || cs[1].Local.Port() != 8080 || cs[2].State != "FIN_WAIT2" ||
		cs[2].Remote != netip.MustParseAddrPort("[fe80::2]:1025") || cs[3].State != "BOUND" {
		t.Errorf("%+v", cs)
	}
	fl := parseNettop(`time,,interface,state,bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,rtt_avg,
21:33:29.1,com.apple.apsd.342,,,900,800,0,0,0,,
21:33:29.1,tcp4 192.168.1.5:51234<->17.57.144.1:5223,en0,Established,100,200,0,0,2896,23.50 ms,
`)
	if f := fl[cs[0].Key()]; f.pid != 342 || f.proc != "com.apple.apsd" || f.rx != 100 || f.tx != 200 || f.rtt != 23.5 || f.retransBytes != 2896 {
		t.Errorf("%+v", fl)
	}
	ifs := parseMacIfaces(`Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll Drop
lo0        16384 <Link#1>                           10     0       1000       10     0       1000     0   0
en0        1500  <Link#4>    aa:bb:cc:dd:ee:ff      20     1       2000       30     2       3000     0   7
en0        1500  192.168.1     192.168.1.5          20     -       2000       30     -       3000     -   -
`)
	if l, e := ifs["lo0"], ifs["en0"]; l.RxBytes != 1000 || e.RxBytes != 2000 || e.TxBytes != 3000 || e.TxErrs != 2 || e.TxDrops != 7 {
		t.Errorf("%+v", ifs)
	}
	m := map[string]uint64{}
	parseMacStats("tcp:\n\t100 packets sent\n\t\t7 data packets (99 bytes) retransmitted\n\t3 listen queue overflows\n", m)
	if m["TcpOutSegs"] != 100 || m["TcpRetransSegs"] != 7 || m["TcpExtListenOverflows"] != 3 {
		t.Error(m)
	}
	rs := parseMacRoutes("Destination Gateway Flags Netif Expire\ndefault 192.168.1.1 UGScg en0\n127 127.0.0.1 UCS lo0\n", false)
	if len(rs) != 2 || !rs[0].Default() || rs[0].Via != "192.168.1.1" {
		t.Error(rs)
	}
	if a := parseMacArp("? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]"); len(a) != 1 || a[0].State != "INCOMPLETE" {
		t.Error(a)
	}
}

func TestRateAfterReset(t *testing.T) {
	if rate(5, 100, 1) != 0 || rate(5, 1, 0) != 0 || rate(30, 10, 2) != 10 {
		t.Error("rate")
	}
	_ = model.Conn{}
}

func FuzzParsers(f *testing.F) {
	f.Add("Tcp: A B\nTcp: 1 2\n")
	f.Add("time,,bytes_in\nx,a.1,3\nx,tcp4 1.1.1.1:1<->2.2.2.2:2,4\n")
	f.Add("tcp4 0 0 1.2.3.4.5 6.7.8.9.10 ESTABLISHED")
	f.Fuzz(func(t *testing.T, s string) {
		m := map[string]uint64{}
		parseNstat(s, m)
		parseSnmp6(s, m)
		parseSoftnet(s)
		parseConntrackStat(s)
		parseSockstat(s)
		parseNetDev(s)
		parseResolv(s)
		parseCgroup(s)
		parseContainerLog(s)
		parseMacNetstat(s)
		parseNettop(s)
		parseMacIfaces(s)
		parseMacStats(s, m)
		parseMacRoutes(s, false)
		parseMacArp(s)
	})
}

func TestHiddenMacStats(t *testing.T) {
	if !hiddenMacStats(map[string]uint64{"TcpInSegs": 0, "TcpOutSegs": 0, "TcpRetransSegs": 0}) {
		t.Error("zeros taken for a reading")
	}
	if hiddenMacStats(map[string]uint64{"TcpInSegs": 5, "TcpOutSegs": 4}) {
		t.Error("a reading taken for a refusal")
	}
}
