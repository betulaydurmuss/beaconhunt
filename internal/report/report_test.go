package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
	"github.com/betulaydurmuss/beaconhunt/internal/connlog"
)

var t0 = time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

func sample() ([]connlog.Conn, beacon.Result) {
	var cs []connlog.Conn
	for i := range 40 {
		cs = append(cs, connlog.Conn{Time: t0.Add(time.Duration(i) * time.Minute), Src: "10.0.0.5", Dst: "203.0.113.66", Port: 443, Service: "ssl", BytesOut: 300, BytesIn: 900})
	}
	for i := range 5 {
		cs = append(cs, connlog.Conn{Time: t0.Add(time.Duration(i*7) * time.Minute), Src: "10.0.0.9", Dst: "198.51.100.4", Port: 80, BytesOut: 100})
	}
	return cs, beacon.Analyze(cs, beacon.Defaults())
}

func TestBuild(t *testing.T) {
	cs, res := sample()
	s := Build(cs, res, 50, t0)
	if s.Conns != 45 || s.Pairs != 2 || s.Beacons != 1 || s.Hosts != 2 || s.Dests != 2 || s.Lines != 50 {
		t.Fatalf("counts %+v", s)
	}
	if s.Risk < 90 || s.BySeverity["critical"] != 1 {
		t.Fatalf("risk %d by %v", s.Risk, s.BySeverity)
	}
	if s.TopHosts[0].Addr != "10.0.0.5" || s.TopHosts[0].Beacons != 1 || s.TopHosts[0].Worst != "critical" {
		t.Fatalf("hosts %+v", s.TopHosts[0])
	}
	if s.TopDests[0].Name != "203.0.113.66" || s.TopDests[0].BytesOut != 12000 {
		t.Fatalf("dests %+v", s.TopDests[0])
	}
	if s.Ports[0].Port != 443 || s.Ports[0].Conns != 40 {
		t.Fatalf("ports %+v", s.Ports)
	}
	if len(s.Rhythm) != 1 || !s.Rhythm[0].Beacon {
		t.Fatalf("rhythm %+v", s.Rhythm)
	}
	total, beaconTotal := 0, 0
	for _, b := range s.Timeline {
		total += b.Conns
		beaconTotal += b.Beacon
	}
	if total != 45 || beaconTotal != 40 {
		t.Fatalf("timeline %d %d", total, beaconTotal)
	}
	var hit bool
	for _, h := range s.Techniques {
		hit = hit || (h.ID == "T1573" && h.Count == 1)
	}
	if !hit {
		t.Fatalf("techniques %+v", s.Techniques)
	}
}

func TestBuildEmpty(t *testing.T) {
	s := Build(nil, beacon.Result{}, 0, t0)
	if s.Conns != 0 || s.Timeline != nil || len(s.Techniques) == 0 {
		t.Fatalf("%+v", s)
	}
}

func TestRender(t *testing.T) {
	cs, res := sample()
	s := Build(cs, res, 50, t0)
	for _, f := range Formats {
		var buf bytes.Buffer
		if err := Render(&buf, f, s, res.Beacons); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if !strings.Contains(buf.String(), "203.0.113.66") {
			t.Errorf("%s lacks the destination:\n%s", f, buf.String())
		}
	}
	var buf bytes.Buffer
	if err := Render(&buf, "json", s, nil); err != nil {
		t.Fatal(err)
	}
	var back struct {
		Beacons []beacon.Beacon `json:"beacons"`
	}
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || back.Beacons == nil {
		t.Fatalf("beacons must encode as a list: %v", err)
	}
	if Render(&buf, "xml", s, nil) == nil {
		t.Fatal("unknown format accepted")
	}
}
