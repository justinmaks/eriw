package capture

import (
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/justinmaks/eriw/internal/files"
	"github.com/justinmaks/eriw/internal/model"
)

const (
	snapLen = 2048
	maxPcap = 500 << 20 // stop writing before a forgotten capture fills a disk
)

// source yields IP packets. Read returns errIdle when nothing arrived for a moment.
type source interface {
	Read(buf []byte) (ip []byte, iface string, out bool, wire int, err error)
	Dropped() uint64
	Close() error
}

var errIdle = errors.New("idle")

// Live is a running capture. It owns one goroutine.
type Live struct {
	*Tracker
	iface string
	src   source
	done  chan struct{}
	stop  chan struct{}

	mu      sync.Mutex
	err     error
	pcap    *os.File
	written int64
	path    string
}

// Start begins capturing on iface; "" means every interface.
func Start(iface string) (*Live, error) {
	src, err := open(iface)
	if err != nil {
		return nil, err
	}
	l := &Live{Tracker: NewTracker(), iface: iface, src: src, done: make(chan struct{}), stop: make(chan struct{})}
	go l.loop()
	return l, nil
}

func (l *Live) loop() {
	defer close(l.done)
	buf := make([]byte, snapLen)
	for {
		select {
		case <-l.stop:
			return
		default:
		}
		ip, iface, out, wire, err := l.src.Read(buf)
		if errors.Is(err, errIdle) {
			continue
		}
		if err != nil {
			l.mu.Lock()
			l.err = err
			l.mu.Unlock()
			return
		}
		if ip == nil {
			continue
		}
		now := time.Now()
		l.Add(now, iface, out, ip, wire)
		l.write(now, ip, wire)
	}
}

func (l *Live) Stop() {
	close(l.stop)
	<-l.done
	l.src.Close()
	l.StopPcap()
}

func (l *Live) Snapshot(now time.Time) model.Capture {
	c := l.Drain(now)
	c.On, c.Iface, c.Dropped = true, l.iface, l.src.Dropped()
	if c.Iface == "" {
		c.Iface = "all"
	}
	l.mu.Lock()
	if l.err != nil {
		c.Err = l.err.Error()
	}
	l.mu.Unlock()
	return c
}

// WritePcap starts saving packets to a new file.
func (l *Live) WritePcap(path string) error {
	f, err := files.Create(path)
	if err != nil {
		return err
	}
	var h [24]byte
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], linkRaw)
	if _, err := f.Write(h[:]); err != nil {
		f.Close()
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pcap != nil {
		l.pcap.Close()
	}
	l.pcap, l.path, l.written = f, path, 24
	return nil
}

func (l *Live) write(at time.Time, ip []byte, wire int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pcap == nil {
		return
	}
	rec := make([]byte, 16+len(ip))
	binary.LittleEndian.PutUint32(rec[0:], uint32(at.Unix()))
	binary.LittleEndian.PutUint32(rec[4:], uint32(at.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(ip)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(max(wire, len(ip))))
	copy(rec[16:], ip)
	n, err := l.pcap.Write(rec)
	l.written += int64(n)
	if err != nil || l.written > maxPcap {
		l.pcap.Close()
		l.pcap = nil
		l.err = errors.New("pcap stopped: 500 MB limit reached")
		if err != nil {
			l.err = err
		}
	}
}

// StopPcap closes the file and returns its path and size; path is "" if none was open.
func (l *Live) StopPcap() (string, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pcap == nil {
		return "", 0
	}
	l.pcap.Close()
	l.pcap = nil
	return l.path, l.written
}
