package capture

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// afPacket uses cooked (SOCK_DGRAM) packet sockets, so every interface type
// hands over plain IP packets.
type afPacket struct {
	fd    int
	names map[int]string
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func open(iface string) (source, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return nil, errors.New("packet capture needs root or CAP_NET_RAW")
		}
		return nil, fmt.Errorf("open capture socket: %w", err)
	}
	s := &afPacket{fd: fd, names: map[int]string{}}
	addr := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL)}
	if iface != "" {
		i, err := net.InterfaceByName(iface)
		if err != nil {
			unix.Close(fd)
			return nil, err
		}
		addr.Ifindex = i.Index
	}
	if err := attachFilter(fd); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("attach filter: %w", err)
	}
	if err := unix.Bind(fd, addr); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// Best effort: a larger buffer rides out bursts. FORCE needs CAP_NET_ADMIN.
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 16<<20) != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	}
	tv := unix.NsecToTimeval(200e6)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return s, nil
}

// attachFilter has the kernel discard what Read would: anything but IP, and the
// second copy of each loopback packet. Every byte skipped here is one that
// cannot overflow the buffer.
func attachFilter(fd int) error {
	prog, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadExtension{Num: bpf.ExtProto},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.ETH_P_IP, SkipTrue: 1},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.ETH_P_IPV6, SkipTrue: 4},
		bpf.LoadExtension{Num: bpf.ExtType},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.PACKET_OUTGOING, SkipTrue: 3},
		bpf.LoadExtension{Num: bpf.ExtLinkLayerType},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.ARPHRD_LOOPBACK, SkipTrue: 1},
		bpf.RetConstant{Val: 0},
		bpf.RetConstant{Val: 1 << 18},
	})
	if err != nil {
		return err
	}
	f := make([]unix.SockFilter, len(prog))
	for i, p := range prog {
		f[i] = unix.SockFilter{Code: p.Op, Jt: p.Jt, Jf: p.Jf, K: p.K}
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]})
}

func (s *afPacket) Read(buf []byte) ([]byte, string, bool, int, error) {
	// MSG_TRUNC makes the return value the length on the wire, not what fit.
	n, from, err := unix.Recvfrom(s.fd, buf, unix.MSG_TRUNC)
	if err != nil {
		if err == unix.EAGAIN || err == unix.EINTR {
			return nil, "", false, 0, errIdle
		}
		if err == unix.ENETDOWN {
			return nil, "", false, 0, errIdle // one interface went away; others continue
		}
		return nil, "", false, 0, err
	}
	ll, ok := from.(*unix.SockaddrLinklayer)
	if !ok || (ll.Protocol != htons(unix.ETH_P_IP) && ll.Protocol != htons(unix.ETH_P_IPV6)) {
		return nil, "", false, 0, nil
	}
	out := ll.Pkttype == unix.PACKET_OUTGOING
	if out && ll.Hatype == unix.ARPHRD_LOOPBACK {
		return nil, "", false, 0, nil // loopback delivers each packet twice
	}
	name, ok := s.names[ll.Ifindex]
	if !ok {
		name = fmt.Sprint(ll.Ifindex)
		if i, err := net.InterfaceByIndex(ll.Ifindex); err == nil {
			name = i.Name
		}
		s.names[ll.Ifindex] = name
	}
	return buf[:min(n, len(buf))], name, out, n, nil
}

// Dropped reports packets lost since the last call; the kernel resets its counter on read.
func (s *afPacket) Dropped() uint64 {
	st, err := unix.GetsockoptTpacketStats(s.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return 0
	}
	return uint64(st.Drops)
}

func (s *afPacket) Close() error { return unix.Close(s.fd) }
