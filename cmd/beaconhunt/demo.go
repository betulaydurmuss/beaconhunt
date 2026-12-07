package main

import (
	"bufio"
	"io"
	"os"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/demo"
)

func init() {
	register(command{"demo", "write a synthetic conn.log with scripted beacons", writeDemo})
}

func writeDemo(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("demo", stderr, "")
	seed := fs.Uint64("seed", 7, "random seed; the same seed gives the same log")
	out := fs.String("out", "", "write to this file instead of stdout")
	allowOut := fs.String("allow-out", "", "also write the matching allowlist here")
	end := fs.String("end", "", "last timestamp, RFC 3339 (default now)")
	span := fs.Duration("span", 24*time.Hour, "how much history to generate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	until := time.Now()
	if *end != "" {
		var err error
		if until, err = time.Parse(time.RFC3339, *end); err != nil {
			return err
		}
	}
	if *allowOut != "" {
		if err := os.WriteFile(*allowOut, []byte(demo.Allowlist), 0o600); err != nil {
			return err
		}
	}
	w := stdout
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	bw := bufio.NewWriter(w)
	if err := demo.New(*seed).History(bw, until, *span); err != nil {
		return err
	}
	return bw.Flush()
}
