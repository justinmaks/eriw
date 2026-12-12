package capture

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestUnprivilegedCapture(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	if l, err := Start("lo0"); err == nil {
		l.Stop() // some machines give users access to BPF, as Wireshark's installer does
	}
}

// TestLiveCapture needs root.
func TestLiveCapture(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := net.InterfaceByName("en0"); err == nil {
		l, err := Start("")
		if err != nil {
			t.Fatal("default interface:", err)
		}
		l.Stop()
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	l, err := Start("lo0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Stop()
	time.Sleep(300 * time.Millisecond)
	resp, err := http.Get(srv.URL + "/hello?secret=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	time.Sleep(time.Second)
	c := l.Snapshot(time.Now())
	if len(c.HTTP) != 1 || c.HTTP[0].Path != "/hello" || c.HTTP[0].Status != 404 {
		t.Errorf("HTTP %+v, %d packets seen, error %q", c.HTTP, c.Seen, c.Err)
	}
}
