package demo

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/allow"
	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
	"github.com/betulaydurmuss/beaconhunt/internal/connlog"
)

var end = time.Date(2026, 11, 30, 21, 0, 0, 0, time.UTC)

func history(t *testing.T, seed uint64) ([]byte, *connlog.Reader, []connlog.Conn, *Generator) {
	t.Helper()
	g := New(seed)
	var buf bytes.Buffer
	if err := g.History(&buf, end, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	r := connlog.NewReader()
	cs, st, err := r.All(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if st.Skipped != 0 {
		t.Fatalf("%d generated rows rejected", st.Skipped)
	}
	return buf.Bytes(), r, cs, g
}

func analyze(t *testing.T, cs []connlog.Conn) beacon.Result {
	t.Helper()
	cfg := beacon.Defaults()
	l, err := allow.Parse(strings.NewReader(Allowlist))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Allow = l
	return beacon.Analyze(cs, cfg)
}

func TestImplantsAreFound(t *testing.T) {
	_, _, cs, _ := history(t, 7)
	res := analyze(t, cs)
	got := map[string]beacon.Beacon{}
	for _, b := range res.Beacons {
		got[b.Dst] = b
	}
	for _, im := range Implants {
		b, ok := got[im.Dst]
		if !ok {
			t.Errorf("implant to %s not reported", im.Dst)
			continue
		}
		if p := time.Duration(b.Period * float64(time.Second)); p < im.Period*8/10 || p > im.Period*12/10 {
			t.Errorf("%s period %v, scripted %v", im.Dst, p, im.Period)
		}
	}
	if b := got["203.0.113.66"]; b.Severity != beacon.Critical || b.Host != "cdn-sync.example.net" {
		t.Errorf("steady https implant: %s %q", b.Severity, b.Host)
	}
	if b := got["198.51.100.10"]; !b.Allowed {
		t.Error("update check should be allowlisted")
	}
	ntp := 0
	for _, b := range res.Beacons {
		if b.Dst == "192.0.2.123" {
			ntp++
			if !b.Allowed {
				t.Error("ntp must be allowlisted")
			}
		}
	}
	if ntp == 0 {
		t.Error("ntp should show up as allowed beacons")
	}
}

func TestBrowsingStaysQuiet(t *testing.T) {
	_, _, cs, _ := history(t, 7)
	for _, b := range analyze(t, cs).Beacons {
		scripted := b.Dst == "192.0.2.123"
		for _, im := range Implants {
			scripted = scripted || (b.Dst == im.Dst && b.Src == im.Src)
		}
		if !scripted && b.Severity >= beacon.Medium {
			t.Errorf("browsing flagged %s: %s %.3f", b.Severity, b.Key, b.Score.Total)
		}
	}
}

func TestOnlyReservedAddresses(t *testing.T) {
	_, _, cs, _ := history(t, 3)
	ok := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("10.20.1.0/24"),
	}
	for _, c := range cs {
		for _, a := range []string{c.Src, c.Dst} {
			addr := netip.MustParseAddr(a)
			in := false
			for _, p := range ok {
				in = in || p.Contains(addr)
			}
			if !in {
				t.Fatalf("address %s outside reserved ranges", a)
			}
		}
		if c.Host != "" && !strings.HasSuffix(c.Host, ".example.com") && !strings.HasSuffix(c.Host, ".example.net") && !strings.HasSuffix(c.Host, ".example.org") {
			t.Fatalf("host %s is not an example domain", c.Host)
		}
	}
}

func TestDeterministic(t *testing.T) {
	a, _, _, _ := history(t, 11)
	b, _, _, _ := history(t, 11)
	if !bytes.Equal(a, b) {
		t.Fatal("same seed must give the same log")
	}
}

func TestLiveContinuesSchedule(t *testing.T) {
	_, r, cs, g := history(t, 5)
	last := cs[len(cs)-1].Time
	n := 0
	for i := 1; i <= 180; i++ {
		for _, row := range g.Live(end.Add(time.Duration(i) * time.Second)) {
			c, ok := r.Line(row)
			if !ok {
				t.Fatalf("live row rejected: %q", row)
			}
			if c.Time.Before(last.Add(-5 * time.Second)) {
				t.Fatalf("live row went back in time: %v < %v", c.Time, last)
			}
			if c.Dst == "203.0.113.66" {
				n++
			}
		}
	}
	if n < 2 || n > 4 {
		t.Fatalf("60 s implant fired %d times in 3 minutes", n)
	}
}
