package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/allow"
	"github.com/betulaydurmuss/beaconhunt/internal/demo"
	"github.com/betulaydurmuss/beaconhunt/internal/logging"
	"github.com/betulaydurmuss/beaconhunt/internal/server"
	"github.com/betulaydurmuss/beaconhunt/internal/store"
	"github.com/betulaydurmuss/beaconhunt/internal/tail"
)

func init() {
	register(command{"serve", "host the live panel on a loopback address", serve})
}

func serve(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("serve", stderr, "[file ...]")
	addr := fs.String("addr", "127.0.0.1:8741", "listen address")
	allowRemote := fs.Bool("allow-remote", false, "permit a listen address other than loopback")
	token := fs.String("token", os.Getenv("BEACONHUNT_TOKEN"), "API token (default $BEACONHUNT_TOKEN)")
	follow := fs.String("follow", "", "log file to follow for live updates")
	demoMode := fs.Bool("demo", false, "serve a synthetic day plus live traffic")
	rate := fs.Duration("demo-rate", time.Second, "tick of the synthetic live traffic")
	every := fs.Duration("analyze-every", 2*time.Second, "how often to re-score live data")
	logFormat := fs.String("log-format", "text", "log format: text or json")
	logLevel := fs.String("log-level", "info", "log level")
	cfgFn := analysisFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := cfgFn()
	if err != nil {
		return err
	}
	if err := guardAddr(*addr, *allowRemote); err != nil {
		return err
	}
	if !*demoMode && *follow == "" && fs.NArg() == 0 {
		return errors.New("nothing to serve: pass log files, -follow or -demo")
	}
	log, err := logging.New(stderr, *logFormat, *logLevel)
	if err != nil {
		return err
	}

	now := time.Now()
	mode, inputs := "files", append([]string(nil), fs.Args()...)
	var gen *demo.Generator
	if *demoMode {
		mode, inputs = "demo", []string{"synthetic conn.log (RFC 5737 addresses)"}
		gen = demo.New(uint64(now.UnixNano())) //nolint:gosec // seed for synthetic data, sign is irrelevant
		if cfg.Allow == nil {
			cfg.Allow, _ = allow.Parse(strings.NewReader(demo.Allowlist))
		}
	}
	st := store.New(cfg)
	for _, name := range fs.Args() {
		if err := loadFile(st, name); err != nil {
			return err
		}
	}
	if gen != nil {
		r, w := io.Pipe()
		go func() { w.CloseWithError(gen.History(w, now, 24*time.Hour)) }()
		if _, err := st.Load(r); err != nil {
			return err
		}
	}
	if *follow != "" {
		mode = "follow"
		inputs = append(inputs, *follow)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go st.Run(ctx, *every)

	if *follow != "" {
		go func() {
			err := tail.Follow(ctx, *follow, tail.Options{}, func(l string) { st.Ingest(l) })
			if err != nil {
				log.Error("follow stopped", "file", *follow, "err", err)
			}
		}()
	}
	if gen != nil {
		go func() {
			t := time.NewTicker(*rate)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case at := <-t.C:
					st.Ingest(gen.Live(at)...)
				}
			}
		}()
	}

	h := server.New(server.Options{
		Store: st,
		Log:   log,
		Token: *token,
		Meta: server.Meta{Version: version, Started: now, Mode: mode, Live: gen != nil || *follow != "",
			Inputs: inputs, Allow: cfg.Allow.Len(), Config: cfg},
	})
	srv := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	sum, bs := st.Snapshot()
	link := panelURL(ln.Addr().String(), *token)
	log.Info("serving", "url", link, "mode", mode, "conns", sum.Conns, "beacons", len(bs))
	fmt.Fprintf(stdout, "panel: %s\n", link)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// guardAddr refuses a listen address outside loopback unless the operator
// opted in. An empty host means every interface.
func guardAddr(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if allowRemote || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q: the panel exposes traffic metadata; use a loopback address or pass -allow-remote with -token", addr)
}

func panelURL(addr, token string) string {
	u := url.URL{Scheme: "http", Host: addr, Path: "/"}
	if token != "" {
		u.RawQuery = url.Values{"token": {token}}.Encode()
	}
	return u.String()
}
