package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
	"github.com/betulaydurmuss/beaconhunt/internal/store"
	"github.com/betulaydurmuss/beaconhunt/internal/tail"
)

func init() {
	register(command{"watch", "follow a log and print beacons as they emerge", watch})
}

func watch(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("watch", stderr, "<file>")
	interval := fs.Duration("interval", 500*time.Millisecond, "poll interval")
	every := fs.Duration("analyze-every", 10*time.Second, "how often to re-score")
	minSev := fs.String("min-severity", "medium", "print beacons at or above this severity")
	cfgFn := analysisFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errUsage
	}
	cfg, err := cfgFn()
	if err != nil {
		return err
	}
	floor, err := beacon.ParseSeverity(*minSev)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st := store.New(cfg)
	// The existing file supplies the Zeek header and the history to score.
	if err := loadFile(st, fs.Arg(0)); err != nil {
		return err
	}
	emit := func(found []beacon.Beacon) {
		for _, b := range found {
			if !b.Allowed && b.Severity >= floor {
				fmt.Fprintf(stdout, "%s  %-8s %.3f  %s\n", b.Last.Format(time.DateTime),
					strings.ToUpper(b.Severity.String()), b.Score.Total, b.Summary)
			}
		}
	}
	_, existing := st.Snapshot()
	emit(existing)

	updates, cancel := st.Subscribe()
	defer cancel()
	go func() {
		for u := range updates {
			emit(u.New)
		}
	}()
	go st.Run(ctx, *every)
	fmt.Fprintf(stderr, "watching %s (ctrl-c to stop)\n", fs.Arg(0))
	return tail.Follow(ctx, fs.Arg(0), tail.Options{Interval: *interval}, func(line string) {
		st.Ingest(line)
	})
}

func loadFile(st *store.Store, name string) error {
	f, err := os.Open(name) // #nosec G304 -- the operator names the log to read
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = st.Load(f)
	return err
}
