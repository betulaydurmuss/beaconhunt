package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardAddr(t *testing.T) {
	for _, c := range []struct {
		addr   string
		remote bool
		ok     bool
	}{
		{"127.0.0.1:8741", false, true},
		{"[::1]:8741", false, true},
		{"localhost:8741", false, true},
		{"0.0.0.0:8741", false, false},
		{":8741", false, false},
		{"203.0.113.5:8741", false, false},
		{"0.0.0.0:8741", true, true},
		{"nonsense", true, false},
	} {
		if err := guardAddr(c.addr, c.remote); (err == nil) != c.ok {
			t.Errorf("guardAddr(%q, %v) = %v", c.addr, c.remote, err)
		}
	}
}

func TestDemoThenScan(t *testing.T) {
	dir := t.TempDir()
	log, allowFile := filepath.Join(dir, "conn.log"), filepath.Join(dir, "allow.txt")
	var out, errb bytes.Buffer
	if code := run([]string{"demo", "-seed", "3", "-end", "2026-11-30T21:00:00Z", "-out", log, "-allow-out", allowFile}, &out, &errb); code != 0 {
		t.Fatalf("demo exit %d: %s", code, errb.String())
	}
	out.Reset()
	if code := run([]string{"scan", "-allow", allowFile, "-format", "markdown", log}, &out, &errb); code != 0 {
		t.Fatalf("scan exit %d: %s", code, errb.String())
	}
	s := out.String()
	for _, want := range []string{"# beaconhunt report", "cdn-sync.example.net", "T1071.004"} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(s, "updates.example.com") {
		t.Error("allowlisted beacon shown without -show-allowed")
	}
	if code := run([]string{"scan", "-allow", allowFile, "-fail-on", "critical", log}, &out, &errb); code != 1 {
		t.Fatalf("-fail-on critical should exit 1, got %d", code)
	}
}

func TestFlagValidation(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		{"scan", "-min-score", "2", "x"},
		{"scan", "-min-checkins", "1", "x"},
		{"scan", "-allow", "/does/not/exist", "x"},
	} {
		if code := run(args, &out, &errb); code != 1 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code := run(nil, &out, &errb); code != 2 || !strings.Contains(errb.String(), "serve") {
		t.Fatalf("usage %d", code)
	}
	if code := run([]string{"bogus"}, &out, &errb); code != 2 {
		t.Fatal("unknown command")
	}
	if code := run([]string{"scan"}, &out, &errb); code != 2 {
		t.Fatal("scan without files")
	}
}

func TestPanelURL(t *testing.T) {
	if got := panelURL("127.0.0.1:8741", "a b"); got != "http://127.0.0.1:8741/?token=a+b" {
		t.Fatal(got)
	}
}
