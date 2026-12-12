package capture

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestNextBPF(t *testing.T) {
	record := func(p []byte, wire uint32) []byte {
		b := make([]byte, 20)
		binary.LittleEndian.PutUint32(b[8:], uint32(len(p)))
		binary.LittleEndian.PutUint32(b[12:], wire)
		binary.LittleEndian.PutUint16(b[16:], 20)
		b = append(b, p...)
		for len(b)%4 != 0 {
			b = append(b, 0xff)
		}
		return b
	}
	// Lengths chosen so that 4-byte and 8-byte alignment differ.
	want := [][]byte{[]byte("a"), []byte("hello"), bytes.Repeat([]byte("x"), 56), []byte("last one")}
	var buf []byte
	for _, p := range want {
		buf = append(buf, record(p, 1500)...)
	}
	for i, p := range want {
		var got []byte
		var wire int
		if got, wire, buf = nextBPF(buf); !bytes.Equal(got, p) || wire != 1500 {
			t.Fatalf("packet %d: %q, wire %d", i, got, wire)
		}
	}
	if len(buf) != 0 {
		t.Error("left over:", len(buf))
	}
	// Damaged buffers end the read. They must not panic or loop.
	whole := record([]byte("hello"), 5)
	for n := range whole[:25] {
		if f, _, rest := nextBPF(whole[:n]); f != nil || rest != nil {
			t.Errorf("accepted %d bytes", n)
		}
	}
	if f, _, rest := nextBPF(make([]byte, 64)); f != nil || rest != nil {
		t.Error("accepted an empty header")
	}
}
