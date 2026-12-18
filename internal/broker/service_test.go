package broker

import (
	"context"
	"net"
	"os"
	"path/filepath"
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

func TestServiceTransformRequest(t *testing.T) {
	b, _, _ := newBroker(t)
	client := serve(t, b)
	ctx := context.Background()
	call := func(req *transformv1.HttpRequest) *transformv1.TransformRequestResponse {
		t.Helper()
		resp, err := client.TransformRequest(ctx, &transformv1.TransformRequestRequest{Request: req})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	const cont = transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE
	const reject = transformv1.TransformAction_TRANSFORM_ACTION_REJECT

	t.Run("inject replaces the caller's credentials", func(t *testing.T) {
		resp := call(&transformv1.HttpRequest{
			Method: "GET", Url: "/repos/ozen/sidepulse", Host: "api.github.com", RemoteAddr: dev1Addr,
			Headers: headers("authorization", "Bearer something-else", "User-Agent", "gh/2.80"),
		})
		got := resp.GetModifiedRequest().GetHeaders()
		if resp.GetAction() != cont || len(got) != 2 || got["Authorization"].GetValues()[0] != "Bearer ghs_1" || got["User-Agent"].GetValues()[0] != "gh/2.80" {
			t.Fatalf("response = %v", resp)
		}
		if resp.GetAnnotations()["decision"] != "inject" {
			t.Errorf("annotations = %v", resp.GetAnnotations())
		}
	})

	t.Run("strip removes the caller's credentials", func(t *testing.T) {
		resp := call(&transformv1.HttpRequest{
			Url: "/torvalds/linux.git/info/refs", Host: "github.com", RemoteAddr: dev1Addr,
			Headers: headers("Authorization", "Basic eDp5", "User-Agent", "git/2.50"),
		})
		got := resp.GetModifiedRequest().GetHeaders()
		if resp.GetAction() != cont || len(got) != 1 || got["User-Agent"] == nil {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("strip without credentials changes nothing", func(t *testing.T) {
		resp := call(&transformv1.HttpRequest{
			Url: "/torvalds/linux.git/info/refs", Host: "github.com", RemoteAddr: dev1Addr,
			Headers: headers("User-Agent", "git/2.50"),
		})
		if resp.GetAction() != cont || resp.GetModifiedRequest() != nil {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("credentials alone are refused", func(t *testing.T) {
		resp := call(&transformv1.HttpRequest{
			Url: "/torvalds/linux.git/info/refs", Host: "github.com", RemoteAddr: dev1Addr,
			Headers: headers("Authorization", "Basic eDp5"),
		})
		if resp.GetAction() != reject || resp.GetResponse().GetStatusCode() != 400 {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("unknown caller is rejected with a message", func(t *testing.T) {
		resp := call(&transformv1.HttpRequest{Url: "/graphql", Host: "api.github.com", RemoteAddr: otherAddr})
		r := resp.GetResponse()
		if resp.GetAction() != reject || r.GetStatusCode() != 403 || string(r.GetBody()) != "github-app-broker: this client is not a configured caller\n" {
			t.Fatalf("response = %v", resp)
		}
	})

	t.Run("other hosts are left alone", func(t *testing.T) {
		resp := call(&transformv1.HttpRequest{Url: "/", Host: "example.com", RemoteAddr: otherAddr, Headers: headers("Authorization", "Bearer x")})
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
}
