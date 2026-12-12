// Package record saves and loads sessions as gzip-compressed JSON lines.
package record

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/justinmaks/eriw/internal/files"
	"github.com/justinmaks/eriw/internal/model"
)

const (
	version = 1
	// Limits for files that came from somebody else.
	maxFrames = 20_000
	maxBytes  = 2 << 30
	maxConns  = 2000
)

type header struct {
	Eriw int `json:"eriw"`
}

type Writer struct {
	mu   sync.Mutex
	f    *os.File
	z    *gzip.Writer
	enc  *json.Encoder
	Path string
}

// Create starts a recording in a new file.
func Create(path string) (*Writer, error) {
	f, err := files.Create(path)
	if err != nil {
		return nil, err
	}
	w := &Writer{f: f, z: gzip.NewWriter(f), Path: path}
	w.enc = json.NewEncoder(w.z)
	if err := w.enc.Encode(header{version}); err != nil {
		f.Close()
		return nil, err
	}
	return w, nil
}

// Write appends one snapshot and flushes, so a crash loses at most that one.
func (w *Writer) Write(s *model.Snapshot) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.enc.Encode(s); err != nil {
		return err
	}
	return w.z.Flush()
}

func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return errors.Join(w.z.Close(), w.f.Close())
}

// Read loads a recording. A truncated file returns the frames that survived.
func Read(path string) ([]*model.Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return read(f, path)
}

func read(r io.Reader, path string) ([]*model.Snapshot, error) {
	z, err := gzip.NewReader(bufio.NewReader(r))
	if err != nil {
		return nil, fmt.Errorf("%s: not an eriw recording", path)
	}
	dec := json.NewDecoder(io.LimitReader(z, maxBytes))
	var h header
	if err := dec.Decode(&h); err != nil || h.Eriw == 0 {
		return nil, fmt.Errorf("%s: not an eriw recording", path)
	}
	if h.Eriw > version {
		return nil, fmt.Errorf("%s: recorded by a newer eriw (format %d, this build reads %d)", path, h.Eriw, version)
	}
	var out []*model.Snapshot
	for len(out) < maxFrames {
		s := &model.Snapshot{}
		if err := dec.Decode(s); err != nil {
			if len(out) == 0 {
				return nil, fmt.Errorf("%s: no readable frames: %w", path, err)
			}
			break // end of file, or the recorder was killed mid-write
		}
		model.CleanAll(s)
		s.Trim(maxConns)
		out = append(out, s)
	}
	return out, nil
}
