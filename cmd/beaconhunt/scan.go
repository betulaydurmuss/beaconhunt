package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
	"github.com/betulaydurmuss/beaconhunt/internal/connlog"
	"github.com/betulaydurmuss/beaconhunt/internal/report"
)

// errBeacons makes scan exit non-zero when -fail-on is met.
var errBeacons = errors.New("beacons at or above the -fail-on severity")

func init() {
	register(command{"scan", "score log files once and print beacons", scan})
}

func scan(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("scan", stderr, "<file|-> ...")
	format := fs.String("format", "table", "output format: "+strings.Join(report.Formats, ", "))
	minSev := fs.String("min-severity", "low", "hide beacons below this severity")
	showAllowed := fs.Bool("show-allowed", false, "also list allowlisted beacons")
	failOn := fs.String("fail-on", "", "exit 1 when a beacon reaches this severity")
	cfgFn := analysisFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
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

	var (
		conns []connlog.Conn
		lines int
	)
	for _, name := range fs.Args() {
		cs, st, err := readFile(name)
		if err != nil {
			return err
		}
		conns = append(conns, cs...)
		lines += st.Lines
	}

	res := beacon.Analyze(conns, cfg)
	var shown []beacon.Beacon
	for _, b := range res.Beacons {
		if (b.Allowed && *showAllowed) || (!b.Allowed && b.Severity >= floor) {
			if *format != "json" {
				b.Intervals = nil
			}
			shown = append(shown, b)
		}
	}
	if err := report.Render(stdout, *format, report.Build(conns, res, lines, time.Now()), shown); err != nil {
		return err
	}
	if *failOn != "" {
		gate, err := beacon.ParseSeverity(*failOn)
		if err != nil {
			return err
		}
		for _, b := range res.Beacons {
			if !b.Allowed && b.Severity >= gate {
				return errBeacons
			}
		}
	}
	return nil
}

// readFile parses one file with its own reader, since each file may carry
// its own Zeek header.
func readFile(name string) ([]connlog.Conn, connlog.Stats, error) {
	r := connlog.NewReader()
	if name == "-" {
		return r.All(os.Stdin)
	}
	f, err := os.Open(name) // #nosec G304 -- the operator names the log to read
	if err != nil {
		return nil, connlog.Stats{}, err
	}
	defer func() { _ = f.Close() }()
	cs, st, err := r.All(f)
	if err != nil {
		return nil, st, fmt.Errorf("%s: %w", name, err)
	}
	return cs, st, nil
}
