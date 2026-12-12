package capture

import "encoding/binary"

// nextBPF splits the first packet off a buffer read from a macOS BPF device.
// Each is preceded by struct bpf_hdr: a timestamp of two 32-bit numbers, the
// captured length, the length on the wire and the header's own size. The next
// one starts at a multiple of four bytes, also on 64-bit machines.
func nextBPF(b []byte) (frame []byte, wire int, rest []byte) {
	if len(b) < 18 {
		return nil, 0, nil
	}
	capLen, wireLen := uint64(binary.LittleEndian.Uint32(b[8:])), binary.LittleEndian.Uint32(b[12:])
	hdr := uint64(binary.LittleEndian.Uint16(b[16:]))
	end := hdr + capLen
	if hdr < 18 || end > uint64(len(b)) {
		return nil, 0, nil
	}
	return b[hdr:end], int(wireLen), b[min((end+3)&^3, uint64(len(b))):]
}
