package capture

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"github.com/gopacket/gopacket/bsdbpf"
	"golang.org/x/sys/unix"
)

type bpfSource struct {
	s     *bsdbpf.BPFSniffer
	iface string
	link  int
	mac   string
	local map[string]bool
}

// open captures on one interface: macOS has no "all interfaces" device that a
// BPF descriptor can bind to without libpcap.
func open(iface string) (src source, err error) {
	// bsdbpf panics when no BPF device can be opened, which is the normal
	// situation for an unprivileged user.
	defer func() {
		if r := recover(); r != nil {
			src, err = nil, errors.New("packet capture needs root on macOS (no accessible /dev/bpf device)")
		}
	}()
	if iface == "" {
		iface = "en0"
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	tv := syscall.Timeval{Usec: 200000}
	s, err := bsdbpf.NewBPFSniffer(iface, &bsdbpf.Options{ReadBufLen: 1 << 19, Timeout: &tv, Immediate: true, PreserveLinkAddr: true})
	if err != nil {
		if os.Geteuid() != 0 {
			return nil, errors.New("packet capture needs root on macOS")
		}
		return nil, fmt.Errorf("open BPF device: %w", err)
	}
	b := &bpfSource{s: s, iface: iface, link: linkEthernet, mac: string(ifi.HardwareAddr), local: map[string]bool{}}
	if len(ifi.HardwareAddr) == 0 {
		b.link = linkNull // loopback and utun prefix a 4-byte address family
	}
	return b, nil
}

func (b *bpfSource) Read([]byte) ([]byte, string, bool, int, error) {
	frame, ci, err := b.s.ReadPacketData()
	if err != nil {
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) || errors.Is(err, unix.ETIMEDOUT) {
			return nil, "", false, 0, errIdle
		}
		return nil, "", false, 0, err
	}
	ip, ok := stripLink(b.link, frame)
	if !ok {
		return nil, "", false, 0, nil
	}
	out := len(frame) >= 12 && b.mac != "" && string(frame[6:12]) == b.mac
	return ip, b.iface, out, ci.Length - (len(frame) - len(ip)), nil
}

func (b *bpfSource) Dropped() uint64 { return 0 }
func (b *bpfSource) Close() error    { return b.s.Close() }
