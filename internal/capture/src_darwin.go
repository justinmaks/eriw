package capture

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

type bpfSource struct {
	fd    int
	iface string
	link  int
	mac   string
	buf   []byte
	rest  []byte // packets read and not yet returned
	drops uint32
}

// open captures on one interface: macOS has no "all interfaces" device that a
// BPF descriptor can bind to.
func open(iface string) (source, error) {
	if iface == "" {
		iface = "en0"
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	fd, err := openBPF()
	if err != nil {
		return nil, err
	}
	s := &bpfSource{fd: fd, iface: iface, mac: string(ifi.HardwareAddr)}
	if err := s.setup(); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("capture on %s: %w", iface, err)
	}
	return s, nil
}

// openBPF takes the first free device. Reading is all that is asked for.
func openBPF() (int, error) {
	for i := range 256 {
		fd, err := syscall.Open(fmt.Sprintf("/dev/bpf%d", i), syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		switch {
		case err == nil:
			return fd, nil
		case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return -1, errors.New("packet capture needs root on macOS")
		case errors.Is(err, syscall.EBUSY):
			continue
		}
		return -1, fmt.Errorf("open BPF device: %w", err)
	}
	return -1, errors.New("every BPF device is in use")
}

func (s *bpfSource) setup() error {
	// The size can only be set before the interface.
	n, err := syscall.SetBpfBuflen(s.fd, 1<<19)
	if err != nil {
		return err
	}
	s.buf = make([]byte, n)
	if err := syscall.SetBpfInterface(s.fd, s.iface); err != nil {
		return err
	}
	if err := syscall.SetBpfImmediate(s.fd, 1); err != nil {
		return err
	}
	if err := syscall.SetBpfTimeout(s.fd, &syscall.Timeval{Usec: 200000}); err != nil {
		return err
	}
	s.link, err = syscall.BpfDatalink(s.fd)
	return err
}

func (s *bpfSource) Read([]byte) ([]byte, string, bool, int, error) {
	if len(s.rest) == 0 {
		n, err := syscall.Read(s.fd, s.buf)
		if err != nil && !errors.Is(err, syscall.EINTR) && !errors.Is(err, syscall.EAGAIN) {
			return nil, "", false, 0, err
		}
		if n <= 0 {
			return nil, "", false, 0, errIdle
		}
		s.rest = s.buf[:n]
	}
	frame, wire, rest := nextBPF(s.rest)
	s.rest = rest
	ip, ok := stripLink(s.link, frame)
	if !ok {
		return nil, "", false, 0, nil
	}
	out := s.link == linkEthernet && s.mac != "" && string(frame[6:12]) == s.mac
	return ip, s.iface, out, wire - (len(frame) - len(ip)), nil
}

// Dropped returns the packets lost since the last call.
func (s *bpfSource) Dropped() uint64 {
	st, err := syscall.BpfStats(s.fd)
	if err != nil {
		return 0
	}
	n := st.Drop - s.drops // wraps correctly
	s.drops = st.Drop
	return uint64(n)
}

func (s *bpfSource) Close() error { return syscall.Close(s.fd) }
