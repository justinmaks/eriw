package tools

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func (e *Env) open() error {
	if e.NS == "" {
		return nil
	}
	f, err := os.Open("/proc/" + strconv.Itoa(e.PID) + "/ns/net")
	if err != nil {
		return err
	}
	// The PID may belong to another process by now; the inode cannot lie.
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || strconv.FormatUint(sys.Ino, 10) != e.NS {
		f.Close()
		return fmt.Errorf("it no longer exists")
	}
	e.ns = f
	return nil
}

func (e *Env) close() {
	if e.ns != nil {
		e.ns.Close()
	}
}

// in runs fn on a thread that has joined the chosen namespace. Sockets stay in
// the namespace they were created in, so only their creation needs this.
func (e *Env) in(fn func() error) error {
	if e.ns == nil {
		return fn()
	}
	runtime.LockOSThread()
	self, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer self.Close()
	if err := unix.Setns(int(e.ns.Fd()), unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("enter namespace (needs root): %w", err)
	}
	err = fn()
	// If going back fails, leave the thread locked: Go then destroys it rather
	// than reusing it in the wrong namespace.
	if unix.Setns(int(self.Fd()), unix.CLONE_NEWNET) == nil {
		runtime.UnlockOSThread()
	}
	return err
}

// file reads a small file from inside the target's filesystem. OpenInRoot stops
// a container from pointing us at host files through a symlink.
func (e *Env) file(name string) (string, error) {
	var f *os.File
	var err error
	if e.ns == nil {
		f, err = os.Open("/" + name)
	} else {
		f, err = os.OpenInRoot("/proc/"+strconv.Itoa(e.PID)+"/root", name)
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readSmall(f)
}
