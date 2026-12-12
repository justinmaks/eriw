package collect

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestEC2Metadata checks the IMDSv2 exchange against a stand-in for the service.
func TestEC2Metadata(t *testing.T) {
	data := map[string]string{"instance-type": "m7g.large", "instance-id": "i-1", "placement/availability-zone": "eu-west-1a",
		"mac": "02:00:00:00:00:01", "network/interfaces/macs/02:00:00:00:00:01/vpc-id": "vpc-1", "network/interfaces/macs/02:00:00:00:00:01/subnet-id": "subnet-1"}
	locked := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest/api/token" && r.Method == "PUT" && r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "" && !locked {
			w.Write([]byte("tok"))
			return
		}
		if r.Header.Get("X-aws-ec2-metadata-token") != "tok" { // IMDSv1 is refused
			w.WriteHeader(401)
			return
		}
		v, ok := data[r.URL.Path[len("/latest/meta-data/"):]]
		if !ok {
			w.WriteHeader(404)
		}
		w.Write([]byte(v))
	}))
	defer srv.Close()
	want := map[string]string{"provider": "EC2", "type": "m7g.large", "id": "i-1", "az": "eu-west-1a", "vpc": "vpc-1", "subnet": "subnet-1"}
	if got := ec2Metadata(srv.URL); !maps.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	locked = true
	if got := ec2Metadata(srv.URL); !maps.Equal(got, map[string]string{"provider": "EC2"}) {
		t.Errorf("metadata refused, got %v", got)
	}
}
