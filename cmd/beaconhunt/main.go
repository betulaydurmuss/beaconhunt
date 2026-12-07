// Command beaconhunt finds command-and-control beacons in Zeek conn.log
// and Squid access.log by scoring the rhythm of outbound conversations.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/betulaydurmuss/beaconhunt/internal/allow"
	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) error
}

var commands = map[string]command{}

func register(c command) { commands[c.name] = c }

// errUsage marks errors already explained by a usage message.
var errUsage = errors.New("usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(stderr)
		return 2
	}
	c, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "beaconhunt: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
	if err := c.run(args[1:], stdout, stderr); err != nil {
		if errors.Is(err, errUsage) || errors.Is(err, flag.ErrHelp) {
			return 2
		}
		fmt.Fprintf(stderr, "beaconhunt %s: %v\n", c.name, err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "beaconhunt - find C2 beacons by the rhythm of outbound connections")
	fmt.Fprintln(w, "\nusage: beaconhunt <command> [flags] [files]")
	fmt.Fprintln(w, "\ncommands:")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "  %-8s %s\n", n, commands[n].summary)
	}
	fmt.Fprintln(w, "\nrun 'beaconhunt <command> -h' for the flags of one command")
}

func newFlags(name string, stderr io.Writer, args string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: beaconhunt %s [flags] %s\n\nflags:\n", name, args)
		fs.PrintDefaults()
	}
	return fs
}

// analysisFlags registers the tuning flags shared by scan, watch and serve.
func analysisFlags(fs *flag.FlagSet) func() (beacon.Config, error) {
	cfg := beacon.Defaults()
	fs.IntVar(&cfg.MinCheckins, "min-checkins", cfg.MinCheckins, "check-ins a conversation needs before it is scored")
	fs.Float64Var(&cfg.MinScore, "min-score", cfg.MinScore, "lowest score reported as a beacon, 0 to 1")
	fs.DurationVar(&cfg.MinPeriod, "min-period", cfg.MinPeriod, "ignore conversations faster than this (streams)")
	fs.DurationVar(&cfg.Merge, "merge", cfg.Merge, "fold calls closer than this into one check-in")
	allowFile := fs.String("allow", "", "file of expected periodic destinations (CIDR, host, port:N)")
	return func() (beacon.Config, error) {
		if cfg.MinCheckins < 3 {
			return cfg, errors.New("-min-checkins must be at least 3")
		}
		if cfg.MinScore < 0 || cfg.MinScore > 1 {
			return cfg, errors.New("-min-score must be between 0 and 1")
		}
		if *allowFile != "" {
			f, err := os.Open(*allowFile) // #nosec G304 -- the operator names the allowlist
			if err != nil {
				return cfg, err
			}
			defer func() { _ = f.Close() }()
			if cfg.Allow, err = allow.Parse(f); err != nil {
				return cfg, fmt.Errorf("%s: %w", *allowFile, err)
			}
		}
		return cfg, nil
	}
}

func init() {
	register(command{"version", "print the version", func(_ []string, stdout, _ io.Writer) error {
		_, err := fmt.Fprintln(stdout, "beaconhunt", version)
		return err
	}})
}
