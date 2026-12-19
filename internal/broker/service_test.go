package broker

import (
	"context"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	transformv1 "github.com/ironsh/iron-proxy/gen/transform/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// serve runs the service on a Unix socket, as iron-proxy reaches it, and
// returns a client for it.
func serve(t *testing.T, b *Broker) transformv1.TransformServiceClient {
	t.Helper()
	// Unix socket paths are limited to about 100 bytes, which t.TempDir can
	// exceed on macOS.
	dir, err := os.MkdirTemp("", "gab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "broker.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	transformv1.RegisterTransformServiceServer(server, NewService(b))
	go func() { _ = server.Serve(listener) }() // Serve returns only when the test stops it.
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient("unix://"+path, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return transformv1.NewTransformServiceClient(conn)
}

func headers(kv ...string) map[string]*transformv1.HeaderValues {
	h := map[string]*transformv1.HeaderValues{}
	for i := 0; i < len(kv); i += 2 {
		h[kv[i]] = &transformv1.HeaderValues{Values: []string{kv[i+1]}}
	}
	return h
}

func headerNames(h map[string]*transformv1.HeaderValues) []string {
	return slices.Sorted(maps.Keys(h))
}

func TestServiceTransformRequest(t *testing.T) {
	b, f, _ := newBroker(t)
	client := serve(t, b)
	ctx := context.Background()
	// call sends a request as iron-proxy does for one it intercepted over
	// TLS, unless sni is empty.
	call := func(sni string, req *transformv1.HttpRequest) *transformv1.TransformRequestResponse {
		t.Helper()
		if req.Method == "" {
			req.Method = "GET"
		}
		resp, err := client.TransformRequest(ctx, &transformv1.TransformRequestRequest{
			Context: &transformv1.TransformContext{Sni: sni},
			Request: req,
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	const cont = transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE
	const reject = transformv1.TransformAction_TRANSFORM_ACTION_REJECT

	t.Run("inject replaces the caller's credentials", func(t *testing.T) {
		resp := call("api.github.com", &transformv1.HttpRequest{
			Url: "/repos/ozen/sidepulse", Host: "api.github.com", RemoteAddr: dev1Addr,
			Headers: headers("authorization", "Bearer something-else", "Cookie", "user_session=abc", "User-Agent", "gh/2.80"),
		})
		got := resp.GetModifiedRequest().GetHeaders()
		if resp.GetAction() != cont || !slices.Equal(headerNames(got), []string{"Authorization", "User-Agent"}) ||
			got["Authorization"].GetValues()[0] != "Bearer ghs_1" || got["User-Agent"].GetValues()[0] != "gh/2.80" {
			t.Fatalf("response = %v", resp)
		}
		if resp.GetAnnotations()["decision"] != "inject" {
			t.Errorf("annotations = %v", resp.GetAnnotations())
		}
	})

	t.Run("strip removes the caller's credentials", func(t *testing.T) {
		resp := call("github.com", &transformv1.HttpRequest{
			Url: "/torvalds/linux.git/info/refs", Host: "github.com", RemoteAddr: dev1Addr,
			Headers: headers("Authorization", "Basic eDp5", "cookie", "user_session=abc", "User-Agent", "git/2.50"),
		})
		got := resp.GetModifiedRequest().GetHeaders()
		if resp.GetAction() != cont || !slices.Equal(headerNames(got), []string{"User-Agent"}) {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("strip removes a cookie on its own", func(t *testing.T) {
		resp := call("github.com", &transformv1.HttpRequest{
			Url: "/ozen/infra", Host: "github.com", RemoteAddr: dev1Addr,
			Headers: headers("Cookie", "user_session=abc", "User-Agent", "curl/8"),
		})
		if got := resp.GetModifiedRequest().GetHeaders(); resp.GetAction() != cont || !slices.Equal(headerNames(got), []string{"User-Agent"}) {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("strip without credentials changes nothing", func(t *testing.T) {
		resp := call("github.com", &transformv1.HttpRequest{
			Url: "/torvalds/linux.git/info/refs", Host: "github.com", RemoteAddr: dev1Addr,
			Headers: headers("User-Agent", "git/2.50"),
		})
		if resp.GetAction() != cont || resp.GetModifiedRequest() != nil {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("plain HTTP gets no token", func(t *testing.T) {
		resp := call("", &transformv1.HttpRequest{
			Url: "http://api.github.com/repos/ozen/sidepulse", Host: "api.github.com", RemoteAddr: dev1Addr,
			Headers: headers("User-Agent", "curl/8", "Authorization", "Bearer x"),
		})
		got := resp.GetModifiedRequest().GetHeaders()
		if resp.GetAction() != cont || !slices.Equal(headerNames(got), []string{"User-Agent"}) || resp.GetAnnotations()["reason"] != "not_tls" {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("credentials alone are refused", func(t *testing.T) {
		resp := call("github.com", &transformv1.HttpRequest{
			Url: "/torvalds/linux.git/info/refs", Host: "github.com", RemoteAddr: dev1Addr,
			Headers: headers("Authorization", "Basic eDp5", "Cookie", "a=b"),
		})
		if resp.GetAction() != reject || resp.GetResponse().GetStatusCode() != 400 {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("unknown caller is rejected with a message", func(t *testing.T) {
		resp := call("api.github.com", &transformv1.HttpRequest{Url: "/graphql", Host: "api.github.com", RemoteAddr: otherAddr})
		r := resp.GetResponse()
		if resp.GetAction() != reject || r.GetStatusCode() != 403 || string(r.GetBody()) != "github-app-broker: this client is not a configured caller\n" {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("the body and its length reach the broker", func(t *testing.T) {
		// iron-proxy cut the body off at its max_request_body_bytes.
		resp := call("api.github.com", &transformv1.HttpRequest{
			Method: "POST", Url: "/graphql", Host: "api.github.com", RemoteAddr: dev1Addr,
			Headers: headers("Content-Length", "2000000", "User-Agent", "gh/2.80"),
			Body:    []byte(`{"query":"mutation { createCommitOnBranch(`),
		})
		if resp.GetAction() != reject || resp.GetResponse().GetStatusCode() != 413 {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("CONNECT is left alone", func(t *testing.T) {
		resp := call("api.github.com", &transformv1.HttpRequest{Method: "CONNECT", Host: "api.github.com:443", RemoteAddr: dev1Addr})
		if resp.GetAction() != cont || resp.GetModifiedRequest() != nil {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("other hosts are left alone", func(t *testing.T) {
		resp := call("example.com", &transformv1.HttpRequest{Url: "/", Host: "example.com", RemoteAddr: otherAddr, Headers: headers("Authorization", "Bearer x")})
		if resp.GetAction() != cont || resp.GetModifiedRequest() != nil {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("responses are left alone", func(t *testing.T) {
		resp, err := client.TransformResponse(ctx, &transformv1.TransformResponseRequest{})
		if err != nil || resp.GetAction() != cont || resp.GetModifiedResponse() != nil {
			t.Fatalf("response = %v, %v", resp, err)
		}
	})

	if _, mints, _ := f.counts(); mints != 1 {
		t.Errorf("mints = %d, want 1: only the injected request needs a token", mints)
	}
}
