// spire-csi-provider delivers SPIFFE identities to pods through the Secrets
// Store CSI Driver. It gets them from the SPIRE agent on the same node.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	delegated "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials/insecure"
	csi "sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"

	"github.com/Codebucket-Solutions/SPIRE-CSI-Provider/internal/provider"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg := provider.Config{
		Tokens:     map[string]string{},
		RetryDelay: 100 * time.Millisecond,
	}

	listen := flag.String("socket", "/provider/spire.sock", "socket for the Secrets Store CSI Driver")
	admin := flag.String("admin-socket", "/run/spire/private/admin.sock", "SPIRE agent admin socket")
	metrics := flag.String("metrics-address", ":8080", "address for metrics and health")

	flag.StringVar(&cfg.TrustDomain, "trust-domain", "", "SPIFFE trust domain")
	flag.StringVar(&cfg.IDPrefix, "id-prefix", "/app/", "path before the namespace in a SPIFFE ID")
	flag.StringVar(&cfg.ClassName, "class-name", "workload-identity", "SecretProviderClass any pod may use; other classes must be named after the pod's service account")
	flag.StringVar(&cfg.KubeletPods, "kubelet-pods", "/var/lib/kubelet/pods", "kubelet pods folder")
	flag.StringVar(&cfg.EnvironmentSuffix, "environment-suffix", "", "namespace ending that {app} leaves out, for example -staging")
	flag.StringVar(&cfg.AudiencePattern, "audience-pattern", "", "regular expression for the audience a SecretProviderClass of type custom, or its pod, may choose; needs exactly one -token")
	flag.DurationVar(&cfg.Timeout, "timeout", 25*time.Second, "longest time to spend on one request")
	flag.Func("token", "token file and its audience, as file=audience; {namespace} is the pod's namespace, {app} the namespace without -environment-suffix; repeatable", func(v string) error {
		name, audience, ok := strings.Cut(v, "=")
		if _, exists := cfg.Tokens[name]; !ok || exists {
			return errors.New("must be a unique file=audience")
		}
		cfg.Tokens[name] = audience
		return nil
	})

	flag.Parse()

	conn, err := grpc.NewClient(
		"unix:"+*admin,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		// Continue as soon as a restarted agent is back; by default, calls fail at
		// once and reconnecting can take two minutes.
		grpc.WithDefaultCallOptions(grpc.WaitForReady(true)),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{
				BaseDelay:  200 * time.Millisecond,
				Multiplier: 1.6,
				Jitter:     0.2,
				MaxDelay:   500 * time.Millisecond,
			},
			MinConnectTimeout: 5 * time.Second,
		}),
	)
	if err != nil {
		return err
	}
	defer conn.Close()

	reg := prometheus.NewRegistry()
	p, err := provider.New(cfg, delegated.NewDelegatedIdentityClient(conn), log, reg)
	if err != nil {
		return err
	}

	// Only root may connect: whoever can call this socket can ask for any pod on the node.
	syscall.Umask(0o177)
	if err := os.Remove(*listen); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", *listen)
	if err != nil {
		return err
	}
	// An old process that is still stopping must not delete the socket of a new one.
	l.(*net.UnixListener).SetUnlinkOnClose(false)

	server := grpc.NewServer()
	csi.RegisterCSIDriverProviderServer(server, p)

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := p.Ready(ctx); err != nil {
			http.Error(w, "no answer from the SPIRE agent", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	web := &http.Server{
		Addr:         *metrics,
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  30 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	failed := make(chan error, 2)
	go func() { failed <- server.Serve(l) }()
	go func() { failed <- web.ListenAndServe() }()
	log.Info("started", "trust_domain", cfg.TrustDomain, "token_files", len(cfg.Tokens))

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}

	log.Info("stopping")
	_ = web.Close()
	force := time.AfterFunc(cfg.Timeout, server.Stop)
	defer force.Stop()
	server.GracefulStop()
	return nil
}
