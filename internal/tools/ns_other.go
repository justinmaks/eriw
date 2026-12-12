//go:build !linux

package tools

import (
	"errors"
	"os"
)

func (e *Env) open() error {
	if e.NS != "" {
		return errors.New("network namespaces are a Linux feature")
	}
	return nil
}
func (e *Env) close()                   {}
func (e *Env) in(fn func() error) error { return fn() }

func (e *Env) file(name string) (string, error) {
	f, err := os.Open("/" + name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readSmall(f)
}
