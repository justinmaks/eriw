package record

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/justinmaks/eriw/internal/model"
)

func TestRecording(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.eriw")
	w, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Create(path); err == nil {
		t.Error("overwrote an existing recording")
	}
	for i := range 5 {
		if err := w.Write(&model.Snapshot{Time: time.Unix(int64(i), 0), Host: model.Host{Name: "h"}}); err != nil {
			t.Fatal(err)
		}
	}
	// Not closed yet: this is what a crash would leave behind.
	fr, err := Read(path)
	if err != nil || len(fr) != 5 || fr[4].Time.Unix() != 4 {
		t.Fatal(len(fr), err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Error("readable by others:", st.Mode())
	}
	link := filepath.Join(t.TempDir(), "link")
	target := filepath.Join(t.TempDir(), "victim")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(link); err == nil {
		t.Error("followed a symbolic link")
	}
}

func TestBadFiles(t *testing.T) {
	gz := func(s string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		z.Write([]byte(s))
		z.Close()
		return b.Bytes()
	}
	for _, c := range []struct {
		in   []byte
		want string
	}{
		{nil, "not an eriw recording"},
		{[]byte("plain text"), "not an eriw recording"},
		{gz("{}"), "not an eriw recording"},
		{gz(`{"eriw":99}`), "newer eriw"},
		{gz(`{"eriw":1}`), "no readable frames"},
		{gz(`{"eriw":1}` + "\n[1,2]"), "no readable frames"},
	} {
		if _, err := read(bytes.NewReader(c.in), "f"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.in, err, c.want)
		}
	}
	if fr, err := read(bytes.NewReader(gz(`{"eriw":1}`+"\nnull\n{}\n{bad")), "f"); err != nil || len(fr) != 2 {
		t.Error(len(fr), err)
	}
}
