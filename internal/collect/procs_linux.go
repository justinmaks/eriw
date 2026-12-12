package collect

import (
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/justinmaks/eriw/internal/model"
)

type proc struct {
	pid       int
	name      string
	container string
	podUID    string
	netns     uint64
}

type procTable struct {
	sockets map[uint32]*proc // socket inode -> owner
	netns   map[uint64]*proc // netns inode -> a process living in it
	fds     []model.ProcFD
	kubelet bool
	// hidden counts processes whose sockets we were not allowed to read.
	hidden int
}

func read(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func nsInode(path string) uint64 {
	var st syscall.Stat_t
	if syscall.Stat(path, &st) != nil {
		return 0
	}
	return st.Ino
}

// scanProcs walks /proc once. Processes exit while we look; every read may fail
// and a failure only means that process is skipped.
func scanProcs() *procTable {
	t := &procTable{sockets: map[uint32]*proc{}, netns: map[uint64]*proc{}}
	dir, err := os.Open("/proc")
	if err != nil {
		return t
	}
	names, _ := dir.Readdirnames(-1)
	dir.Close()
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		base := "/proc/" + n
		p := &proc{pid: pid, name: model.Clean(strings.TrimSpace(read(base + "/comm")))}
		if p.name == "kubelet" {
			t.kubelet = true
		}
		p.container, p.podUID = parseCgroup(read(base + "/cgroup"))
		if p.netns = nsInode(base + "/ns/net"); p.netns != 0 {
			// Prefer the lowest PID: it outlives the short-lived children.
			if old := t.netns[p.netns]; old == nil || pid < old.pid {
				t.netns[p.netns] = p
			}
		}
		fd, err := os.Open(base + "/fd")
		if err != nil {
			if os.IsPermission(err) {
				t.hidden++
			}
			continue
		}
		fds, _ := fd.Readdirnames(-1)
		fd.Close()
		socks := 0
		for _, f := range fds {
			l, err := os.Readlink(base + "/fd/" + f)
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(l[8:len(l)-1], 10, 32)
			if err != nil {
				continue
			}
			socks++
			// A forked child shares its parent's sockets; keep the parent.
			if old := t.sockets[uint32(ino)]; old == nil || pid < old.pid {
				t.sockets[uint32(ino)] = p
			}
		}
		if socks > 0 && len(fds) >= 100 {
			if lim := fdLimit(read(base + "/limits")); lim > 0 {
				t.fds = append(t.fds, model.ProcFD{PID: pid, Open: len(fds), Limit: lim, Name: p.name})
			}
		}
	}
	return t
}

func fdLimit(limits string) int {
	for _, l := range strings.Split(limits, "\n") {
		if rest, ok := strings.CutPrefix(l, "Max open files"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				n, _ := strconv.Atoi(f[0])
				return n
			}
		}
	}
	return 0
}
