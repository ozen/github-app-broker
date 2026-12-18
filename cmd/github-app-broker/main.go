// Command github-app-broker serves iron-proxy's gRPC transform interface on a
// Unix socket. It gives each configured caller short-lived GitHub App tokens
// limited to its repositories, without the caller ever holding one.
//
// SIGHUP reloads the configuration file; SIGINT and SIGTERM stop the broker
// and revoke its tokens.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	transformv1 "github.com/ironsh/iron-proxy/gen/transform/v1"
	"google.golang.org/grpc"

	"github.com/ozen/github-app-broker/internal/broker"
	"github.com/ozen/github-app-broker/internal/config"
)

const (
	defaultConfig = "/etc/github-app-broker/config.yaml"
	stopTimeout   = 10 * time.Second
	revokeTimeout = 10 * time.Second
)

func main() {
	os.Exit(run())
}

func run() int {
	configDefault := os.Getenv("GITHUB_APP_BROKER_CONFIG")
	if configDefault == "" {
		configDefault = defaultConfig
	}
	configPath := flag.String("config", configDefault, "configuration file (env GITHUB_APP_BROKER_CONFIG)")
	check := flag.Bool("check", false, "check the configuration file and exit")
	logLevel := flag.String("log-level", "info", "debug, info, warn or error")
	flag.Parse()

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintf(os.Stderr, "-log-level: %v\n", err)
		return 2
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	d, err := newDaemon(*configPath, broker.Options{Logger: logger})
	if err != nil {
		logger.Error("could not load the configuration", "error", err)
		return 1
	}
	if *check {
		fmt.Println("The configuration is valid.")
		return 0
	}

	listener, err := listenUnix(d.cfg.Listen, d.cfg.Mode)
	if err != nil {
		logger.Error("could not listen", "socket", d.cfg.Listen, "error", err)
		return 1
	}
	server := grpc.NewServer()
	transformv1.RegisterTransformServiceServer(server, d.svc)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	logger.Info("listening", "socket", d.cfg.Listen, "callers", len(d.cfg.Callers))

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	for {
		select {
		case err := <-served:
			logger.Error("the server stopped", "error", err)
			d.cleanup()
			return 1
		case sig := <-signals:
			if sig == syscall.SIGHUP {
				d.reload()
				continue
			}
			logger.Info("stopping", "signal", sig.String())
			stop(server)
			d.cleanup()
			return 0
		}
	}
}

// daemon holds the running configuration and the revocations in flight.
type daemon struct {
	path   string
	opts   broker.Options
	logger *slog.Logger
	cfg    *config.Config
	svc    *broker.Service
	// retiring counts the revocations that reloads started.
	retiring sync.WaitGroup
}

func newDaemon(path string, opts broker.Options) (*daemon, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &daemon{
		path:   path,
		opts:   opts,
		logger: opts.Logger,
		cfg:    cfg,
		svc:    broker.NewService(broker.New(cfg, opts)),
	}, nil
}

// reload loads the configuration again, or keeps the current one if the new
// one isn't valid. It revokes the tokens of grants that changed or left in
// the background; cleanup waits for that.
func (d *daemon) reload() {
	cfg, err := config.Load(d.path)
	if err != nil {
		d.logger.Error("kept the current configuration: the new one isn't valid", "error", err)
		return
	}
	if cfg.Listen != d.cfg.Listen || cfg.Mode != d.cfg.Mode {
		d.logger.Warn("listen and socket_mode change only on restart")
	}
	next, retire := d.svc.Broker().Next(cfg)
	d.svc.SetBroker(next)
	d.cfg = cfg
	d.logger.Info("reloaded the configuration", "callers", len(cfg.Callers))
	d.retiring.Add(1)
	go func() {
		defer d.retiring.Done()
		ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
		defer cancel()
		retire(ctx)
	}()
}

// cleanup revokes every token that may still be valid: the current grants',
// and those of grants that reloads retired.
func (d *daemon) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	defer cancel()
	d.svc.Broker().RevokeAll(ctx)
	d.retiring.Wait()
}

// stop lets requests in flight finish, up to stopTimeout.
func stop(server *grpc.Server) {
	done := make(chan struct{})
	go func() {
		server.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(stopTimeout):
		server.Stop()
	}
}

// listenUnix listens on a Unix socket at path and sets its mode. It replaces
// a socket that nothing listens on, as a crashed broker leaves behind, but
// refuses to take over a live one or replace any other file.
func listenUnix(path string, mode os.FileMode) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode().Type() != os.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			conn.Close()
			return nil, fmt.Errorf("another process is listening on %s", path)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("checking the existing socket %s: %w", path, err)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}
