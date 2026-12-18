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

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("could not load the configuration", "error", err)
		return 1
	}
	if *check {
		fmt.Println("The configuration is valid.")
		return 0
	}

	listener, err := listenUnix(cfg.Listen, cfg.Mode)
	if err != nil {
		logger.Error("could not listen", "socket", cfg.Listen, "error", err)
		return 1
	}
	svc := broker.NewService(broker.New(cfg, broker.Options{Logger: logger}))
	server := grpc.NewServer()
	transformv1.RegisterTransformServiceServer(server, svc)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	logger.Info("listening", "socket", cfg.Listen, "callers", len(cfg.Callers))

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	for {
		select {
		case err := <-served:
			logger.Error("the server stopped", "error", err)
			return 1
		case sig := <-signals:
			if sig == syscall.SIGHUP {
				cfg = reload(logger, svc, *configPath, cfg)
				continue
			}
			logger.Info("stopping", "signal", sig.String())
			stop(server)
			ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
			svc.Broker().RevokeAll(ctx)
			cancel()
			return 0
		}
	}
}

// reload loads the configuration again and returns it, or keeps the current
// one if the new one isn't valid.
func reload(logger *slog.Logger, svc *broker.Service, path string, current *config.Config) *config.Config {
	cfg, err := config.Load(path)
	if err != nil {
		logger.Error("kept the current configuration: the new one isn't valid", "error", err)
		return current
	}
	if cfg.Listen != current.Listen || cfg.Mode != current.Mode {
		logger.Warn("listen and socket_mode change only on restart")
	}
	next, retire := svc.Broker().Next(cfg)
	svc.SetBroker(next)
	logger.Info("reloaded the configuration", "callers", len(cfg.Callers))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
		defer cancel()
		retire(ctx)
	}()
	return cfg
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

// listenUnix listens on a Unix socket at path, replacing a stale socket but
// nothing else, and sets its mode.
func listenUnix(path string, mode os.FileMode) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode().Type() != os.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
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
