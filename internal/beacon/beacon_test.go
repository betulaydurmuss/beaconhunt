package beacon

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/allow"
	"github.com/betulaydurmuss/beaconhunt/internal/connlog"
)

var t0 = time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

// series builds n calls every period seconds with uniform jitter of
// +/- jitter*period and a byte size of out +/- sizeJitter.
func series(rng *rand.Rand, src, dst string, port, n int, period, jitter float64, out int64) []connlog.Conn {
	var cs []connlog.Conn
	t := 0.0
	for range n {
		cs = append(cs, connlog.Conn{
			Time: t0.Add(time.Duration(t * float64(time.Second))), Src: src, Dst: dst, Port: port,
			Proto: "tcp", BytesOut: out + rng.Int64N(8), BytesIn: 900,
		})
		t += period * (1 + jitter*(2*rng.Float64()-1))
	}
	return cs
}

func rng() *rand.Rand { return rand.New(rand.NewPCG(1, 2)) }

func find(bs []Beacon, dst string) (Beacon, bool) {
	for _, b := range bs {
		if b.Dst == dst {
			return b, true
		}
	}
	return Beacon{}, false
}

func TestSteadyBeaconScoresCritical(t *testing.T) {
	r := Analyze(series(rng(), "10.0.0.5", "203.0.113.66", 443, 200, 60, 0.02, 320), Defaults())
	if len(r.Beacons) != 1 {
		t.Fatalf("beacons: %d", len(r.Beacons))
	}
	b := r.Beacons[0]
	if b.Severity != Critical || b.Score.Total < 0.92 {
		t.Fatalf("score %+v severity %s", b.Score, b.Severity)
	}
	if b.Period < 59 || b.Period > 61 || b.Jitter > 0.05 {
		t.Fatalf("period %v jitter %v", b.Period, b.Jitter)
	}
	ids := []string{b.Techniques[0].ID, b.Techniques[1].ID}
	if !slices.Equal(ids, []string{"T1071.001", "T1573"}) {
		t.Fatalf("techniques %v", ids)
	}
	if !strings.Contains(b.Summary, "every 1m") {
		t.Fatalf("summary %q", b.Summary)
	}
}

func TestJitteredBeaconStillFound(t *testing.T) {
	r := Analyze(series(rng(), "10.0.0.6", "192.0.2.77", 80, 300, 30, 0.35, 200), Defaults())
	b, ok := find(r.Beacons, "192.0.2.77")
	if !ok {
		t.Fatalf("35%% jitter beacon missed: %+v", r.Candidates)
	}
	if b.Score.Skew < 0.7 || b.Score.Coverage < 0.95 {
		t.Fatalf("jitter should keep skew and coverage high: %+v", b.Score)
	}
	if b.Severity >= Critical {
		t.Fatalf("jittered beacon should rank below a steady one, got %s", b.Severity)
	}
}

func TestRandomBrowsingIsNotABeacon(t *testing.T) {
	g := rng()
	var cs []connlog.Conn
	tm := 0.0
	for range 150 {
		tm += g.ExpFloat64() * 400
		if g.IntN(4) == 0 {
			tm += 3600 * g.Float64() * 3
		}
		cs = append(cs, connlog.Conn{Time: t0.Add(time.Duration(tm * float64(time.Second))), Src: "10.0.0.7", Dst: "198.51.100.40", Port: 443, BytesOut: int64(200 + g.IntN(40000))})
	}
	r := Analyze(cs, Defaults())
	if len(r.Beacons) != 0 {
		t.Fatalf("random traffic flagged: %+v", r.Beacons[0].Score)
	}
	if len(r.Candidates) != 1 {
		t.Fatal("it should still be a scored candidate")
	}
}

func TestTooFewCheckinsAndStreams(t *testing.T) {
	cfg := Defaults()
	if r := Analyze(series(rng(), "a", "203.0.113.1", 443, 11, 60, 0, 10), cfg); len(r.Candidates) != 0 {
		t.Fatal("11 check-ins must not be scored")
	}
	if r := Analyze(series(rng(), "a", "203.0.113.1", 443, 100, 5, 0, 10), cfg); len(r.Candidates) != 0 {
		t.Fatal("a 5 s period is a stream")
	}
}

func TestMergeFoldsBursts(t *testing.T) {
	base := series(rng(), "10.0.0.5", "203.0.113.66", 443, 30, 120, 0, 300)
	var cs []connlog.Conn
	for _, c := range base {
		d := c
		d.Time = c.Time.Add(300 * time.Millisecond)
		cs = append(cs, c, d)
	}
	b := Analyze(cs, Defaults()).Beacons[0]
	if b.Count != 60 || b.Checkins != 30 || b.Period != 120 {
		t.Fatalf("count %d checkins %d period %v", b.Count, b.Checkins, b.Period)
	}
	if b.BytesOut < 600 {
		t.Fatalf("merged bytes should add up, got %v", b.BytesOut)
	}
}

func TestAllowListedIsInfoAndLast(t *testing.T) {
	cfg := Defaults()
	l, _ := allow.Parse(strings.NewReader("192.0.2.123"))
	cfg.Allow = l
	cs := series(rng(), "10.0.0.5", "192.0.2.123", 123, 50, 1024, 0, 48)
	cs = append(cs, series(rng(), "10.0.0.5", "203.0.113.66", 443, 50, 300, 0.2, 300)...)
	r := Analyze(cs, cfg)
	if len(r.Beacons) != 2 {
		t.Fatalf("beacons %d", len(r.Beacons))
	}
	if r.Beacons[1].Dst != "192.0.2.123" || !r.Beacons[1].Allowed || r.Beacons[1].Severity != Info {
		t.Fatalf("allowed beacon must be info and sorted last: %+v", r.Beacons[1])
	}
}

func TestTechniqueMapping(t *testing.T) {
	cases := []struct {
		b    Beacon
		want []string
	}{
		{Beacon{Port: 53, Service: "dns"}, []string{"T1071.004"}},
		{Beacon{Port: 9001}, []string{"T1071"}},
		{Beacon{Port: 4444, Service: "ssl"}, []string{"T1071.001", "T1573", "T1571"}},
		{Beacon{Port: 8443, BytesOut: 48000, BytesIn: 300}, []string{"T1071.001", "T1573", "T1029", "T1041"}},
	}
	for _, c := range cases {
		var got []string
		for _, t := range techniques(c.b) {
			got = append(got, t.ID)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%+v: got %v want %v", c.b, got, c.want)
		}
	}
}

func TestIDStableAndIntervalsBounded(t *testing.T) {
	cfg := Defaults()
	cfg.KeepIntervals = 50
	cs := series(rng(), "10.0.0.5", "203.0.113.66", 443, 200, 60, 0.05, 320)
	a, b := Analyze(cs, cfg).Beacons[0], Analyze(cs[:150], cfg).Beacons[0]
	if a.ID != b.ID || len(a.ID) != 10 {
		t.Fatal("id must depend on the conversation only")
	}
	if len(a.Intervals) != 50 {
		t.Fatalf("intervals %d", len(a.Intervals))
	}
}

func TestSeverity(t *testing.T) {
	b, _ := json.Marshal(High)
	if string(b) != `"high"` {
		t.Fatalf("marshal %s", b)
	}
	var s Severity
	if err := json.Unmarshal([]byte(`"Medium"`), &s); err != nil || s != Medium {
		t.Fatal("unmarshal")
	}
	if _, err := ParseSeverity("x"); err == nil {
		t.Fatal("bogus severity")
	}
	if severityFor(0.95) != Critical || severityFor(0.86) != High || severityFor(0.8) != Medium || severityFor(0.6) != Low {
		t.Fatal("thresholds")
	}
}

func TestHuman(t *testing.T) {
	for in, want := range map[float64]string{45: "45s", 60: "1m", 90: "1m30s", 5400: "1.5h"} {
		if got := Human(in); got != want {
			t.Errorf("Human(%v) = %s, want %s", in, got, want)
		}
	}
}
