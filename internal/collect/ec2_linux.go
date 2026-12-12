package collect

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// onEC2 decides from DMI alone, so no other machine ever sees a metadata request.
func onEC2() bool {
	for _, f := range []string{"sys_vendor", "bios_vendor"} {
		b, _ := os.ReadFile("/sys/class/dmi/id/" + f)
		if strings.Contains(string(b), "Amazon EC2") {
			return true
		}
	}
	return false
}

// ec2Metadata uses IMDSv2. From a pod the hop limit may stop the reply; that is
// not an error worth more than missing details.
func ec2Metadata(base string) map[string]string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	call := func(method, path, header, value string) string {
		req, err := http.NewRequestWithContext(ctx, method, base+path, nil)
		if err != nil {
			return ""
		}
		req.Header.Set(header, value)
		// Metadata must never go through a proxy.
		resp, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode != 200 {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	out := map[string]string{"provider": "EC2"}
	token := call("PUT", "/latest/api/token", "X-aws-ec2-metadata-token-ttl-seconds", "300")
	if token == "" {
		return out
	}
	get := func(p string) string {
		return call("GET", "/latest/meta-data/"+p, "X-aws-ec2-metadata-token", token)
	}
	for k, p := range map[string]string{"type": "instance-type", "id": "instance-id", "az": "placement/availability-zone"} {
		if v := get(p); v != "" {
			out[k] = v
		}
	}
	if mac := get("mac"); mac != "" {
		for k, p := range map[string]string{"vpc": "vpc-id", "subnet": "subnet-id"} {
			if v := get("network/interfaces/macs/" + mac + "/" + p); v != "" {
				out[k] = v
			}
		}
	}
	return out
}
