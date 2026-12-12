package collect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/justinmaks/eriw/internal/model"
)

type container struct {
	name, pod, namespace string
}

// resolver maps container IDs, pod UIDs and IPs to names. Sources, all optional:
// the Docker socket, kubelet log directories, and the cluster API.
type resolver struct {
	mu         sync.Mutex
	containers map[string]container // by container ID
	pods       map[string]container // by pod UID
	ips        map[string]string    // peer IP -> name
	docker     *http.Client
	api        *clusterAPI
	stop       context.CancelFunc
}

func newResolver(useAPI bool) *resolver {
	ctx, cancel := context.WithCancel(context.Background())
	r := &resolver{stop: cancel}
	for _, p := range []string{"/var/run/docker.sock", "/host/var/run/docker.sock"} {
		if _, err := os.Stat(p); err == nil {
			r.docker = &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", p)
				}}}
			break
		}
	}
	if useAPI {
		r.api = newClusterAPI()
	}
	r.refresh(ctx)
	// Refreshing in the background keeps a slow daemon from stalling collection.
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				r.refresh(ctx)
			}
		}
	}()
	return r
}

func (r *resolver) refresh(ctx context.Context) {
	cs, pods, ips := map[string]container{}, map[string]container{}, map[string]string{}
	for _, root := range []string{"", "/host"} {
		ents, _ := os.ReadDir(root + "/var/log/containers")
		for _, e := range ents {
			if pod, ns, name, id, ok := parseContainerLog(e.Name()); ok {
				cs[id] = container{name, pod, ns}
			}
		}
		ents, _ = os.ReadDir(root + "/var/log/pods")
		for _, e := range ents {
			if p := strings.Split(e.Name(), "_"); len(p) == 3 {
				pods[p[2]] = container{"", p[1], p[0]}
			}
		}
	}
	if r.docker != nil {
		r.fromDocker(ctx, cs, ips)
	}
	if r.api != nil {
		r.api.names(ctx, ips)
	}
	for k, c := range cs {
		cs[k] = container{model.Clean(c.name), model.Clean(c.pod), model.Clean(c.namespace)}
	}
	for k, v := range ips {
		ips[k] = model.Clean(v)
	}
	r.mu.Lock()
	r.containers, r.pods, r.ips = cs, pods, ips
	r.mu.Unlock()
}

func (r *resolver) fromDocker(ctx context.Context, cs map[string]container, ips map[string]string) {
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://docker/containers/json", nil)
	resp, err := r.docker.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var list []struct {
		ID              string `json:"Id"`
		Names           []string
		Labels          map[string]string
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress, GlobalIPv6Address string }
		}
	}
	if json.NewDecoder(resp.Body).Decode(&list) != nil {
		return
	}
	for _, c := range list {
		if len(c.Names) == 0 {
			continue
		}
		name := strings.TrimPrefix(c.Names[0], "/")
		ct := container{name: name}
		if pod := c.Labels["io.kubernetes.pod.name"]; pod != "" {
			ct = container{c.Labels["io.kubernetes.container.name"], pod, c.Labels["io.kubernetes.pod.namespace"]}
		}
		cs[c.ID] = ct
		for _, n := range c.NetworkSettings.Networks {
			for _, ip := range []string{n.IPAddress, n.GlobalIPv6Address} {
				if ip != "" {
					ips[ip] = name
				}
			}
		}
	}
}

func (r *resolver) lookup(id, podUID string) (container, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.containers[id]
	if p, found := r.pods[podUID]; found && podUID != "" {
		c.pod, c.namespace, ok = p.pod, p.namespace, true
	}
	return c, ok
}

func (r *resolver) names() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ips // replaced wholesale on refresh, never mutated
}

// clusterAPI lists pods and services with the pod's own service account.
type clusterAPI struct {
	base, token, namespace string
	http                   *http.Client
}

func newClusterAPI() *clusterAPI {
	const dir = "/var/run/secrets/kubernetes.io/serviceaccount"
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	token, err := os.ReadFile(filepath.Join(dir, "token"))
	ca, err2 := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if host == "" || err != nil || err2 != nil {
		return nil
	}
	ns, _ := os.ReadFile(filepath.Join(dir, "namespace"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &clusterAPI{
		base: "https://" + net.JoinHostPort(host, port), token: strings.TrimSpace(string(token)),
		namespace: strings.TrimSpace(string(ns)),
		http: &http.Client{Timeout: 5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}},
	}
}

func (a *clusterAPI) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", a.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
}

func (a *clusterAPI) names(ctx context.Context, ips map[string]string) {
	type list struct {
		Items []struct {
			Metadata struct{ Name, Namespace string }
			Spec     struct {
				HostNetwork bool
				ClusterIPs  []string
			}
			Status struct{ PodIPs []struct{ IP string } }
		}
	}
	for _, kind := range []string{"pods", "services"} {
		var l list
		// Cluster-wide first; most service accounts can only see their own namespace.
		if a.get(ctx, "/api/v1/"+kind, &l) != nil &&
			a.get(ctx, "/api/v1/namespaces/"+a.namespace+"/"+kind, &l) != nil {
			continue
		}
		for _, it := range l.Items {
			name := it.Metadata.Namespace + "/" + it.Metadata.Name
			if kind == "services" {
				for _, ip := range it.Spec.ClusterIPs {
					if ip != "None" {
						ips[ip] = "svc:" + name
					}
				}
			} else if !it.Spec.HostNetwork {
				for _, ip := range it.Status.PodIPs {
					ips[ip.IP] = name
				}
			}
		}
	}
}
