// Package demo writes a synthetic Zeek conn.log with scripted beacons
// hidden in ordinary browsing, so the tool can be shown without real
// traffic. External addresses come from the RFC 5737 documentation
// ranges and host names from the RFC 2606 example domains; the inside is
// 10.20.1.0/24.
package demo

import (
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"sort"
	"strings"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/connlog"
)

// Fields is the header the generator writes: the stock conn.log columns
// plus a server_name column, as produced by SNI-enrichment scripts.
var Fields = connlog.DefaultFields + " server_name"

// Allowlist marks the demo's benign periodic traffic.
const Allowlist = `# time and update checks are periodic by design
192.0.2.123
updates.example.com
`

// Implant describes one scripted periodic conversation.
type Implant struct {
	Src, Dst, Host string
	Port           int
	Proto, Service string
	Period         time.Duration
	Jitter         float64
	Out, In        int64
	SizeJitter     float64
}

// Implants are the scripted beacons, benign ones last.
var Implants = []Implant{
	{"10.20.1.23", "203.0.113.66", "cdn-sync.example.net", 443, "tcp", "ssl", 60 * time.Second, 0.03, 310, 1180, 0.03},
	{"10.20.1.31", "198.51.100.23", "", 53, "udp", "dns", 5 * time.Minute, 0.02, 64, 120, 0.05},
	{"10.20.1.12", "203.0.113.140", "backup-sync.example.com", 8443, "tcp", "ssl", 15 * time.Minute, 0.08, 48000, 320, 0.04},
	{"10.20.1.44", "203.0.113.201", "", 4444, "tcp", "ssl", 2 * time.Minute, 0.15, 540, 2200, 0.1},
	{"10.20.1.17", "192.0.2.77", "telemetry.example.org", 80, "tcp", "http", 30 * time.Second, 0.45, 220, 640, 0.3},
	{"10.20.1.5", "198.51.100.10", "updates.example.com", 443, "tcp", "ssl", time.Hour, 0.02, 900, 5200, 0.05},
}

var sites = []struct{ addr, host string }{
	{"203.0.113.10", "www.example.com"}, {"203.0.113.11", "static.example.com"}, {"203.0.113.12", "mail.example.org"},
	{"203.0.113.30", "news.example.net"}, {"203.0.113.31", "video.example.net"}, {"198.51.100.40", "docs.example.org"},
	{"198.51.100.41", "chat.example.com"}, {"198.51.100.42", "maps.example.net"}, {"198.51.100.43", "shop.example.com"},
	{"192.0.2.20", "wiki.example.org"}, {"192.0.2.21", "api.example.com"}, {"192.0.2.22", "fonts.example.net"},
	{"203.0.113.50", "cdn.example.org"}, {"203.0.113.51", "img.example.com"}, {"198.51.100.60", "git.example.org"},
}

// Generator builds history and the live trickle.
type Generator struct {
	rng  *rand.Rand
	next []time.Time
	ntp  []time.Time
}

// New returns a generator; the same seed gives the same log.
func New(seed uint64) *Generator {
	return &Generator{rng: rand.New(rand.NewPCG(seed, seed^0x5851f42d4c957f2d))} // #nosec G404 -- synthetic demo data
}

func hosts() []string {
	out := make([]string, 0, 25)
	for i := 10; i < 35; i++ {
		out = append(out, fmt.Sprintf("10.20.1.%d", i))
	}
	return out
}

// History writes a header and span of traffic ending at end. It also
// primes the schedule Live continues from.
func (g *Generator) History(w io.Writer, end time.Time, span time.Duration) error {
	end = end.UTC()
	start := end.Add(-span)
	var cs []connlog.Conn

	g.next = make([]time.Time, len(Implants))
	for i, im := range Implants {
		t := start.Add(time.Duration(g.rng.Float64() * float64(im.Period)))
		for !t.After(end) {
			cs = append(cs, g.call(im, t))
			t = t.Add(g.gap(im))
		}
		g.next[i] = t
	}

	hs := hosts()
	g.ntp = make([]time.Time, len(hs))
	for i, h := range hs {
		t := start.Add(time.Duration(g.rng.IntN(1024)) * time.Second)
		for !t.After(end) {
			cs = append(cs, g.ntpCall(h, t))
			t = t.Add(1024 * time.Second)
		}
		g.ntp[i] = t
	}

	for _, h := range hs {
		t := start
		for {
			t = t.Add(g.browseGap(t))
			if t.After(end) {
				break
			}
			cs = append(cs, g.session(h, t)...)
		}
	}

	sort.SliceStable(cs, func(i, j int) bool { return cs[i].Time.Before(cs[j].Time) })
	if _, err := fmt.Fprintf(w, "#separator \\x09\n#path\tconn\n#fields\t%s\n", strings.ReplaceAll(Fields, " ", "\t")); err != nil {
		return err
	}
	for _, c := range cs {
		if !c.Time.After(end) {
			if _, err := fmt.Fprintln(w, g.row(c)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Live returns rows due up to now: implant check-ins at their scheduled
// times and, sometimes, a browsing session. History must run first.
func (g *Generator) Live(now time.Time) []string {
	now = now.UTC()
	var cs []connlog.Conn
	for i, im := range Implants {
		for i < len(g.next) && !g.next[i].After(now) {
			cs = append(cs, g.call(im, g.next[i]))
			g.next[i] = g.next[i].Add(g.gap(im))
		}
	}
	for i, h := range hosts() {
		for i < len(g.ntp) && !g.ntp[i].After(now) {
			cs = append(cs, g.ntpCall(h, g.ntp[i]))
			g.ntp[i] = g.ntp[i].Add(1024 * time.Second)
		}
	}
	if g.rng.IntN(3) == 0 {
		hs := hosts()
		cs = append(cs, g.session(hs[g.rng.IntN(len(hs))], now.Add(-2*time.Second))...)
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].Time.Before(cs[j].Time) })
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		if !c.Time.After(now) {
			out = append(out, g.row(c))
		}
	}
	return out
}

func (g *Generator) gap(im Implant) time.Duration {
	f := 1 + im.Jitter*(2*g.rng.Float64()-1)
	return time.Duration(float64(im.Period) * f)
}

func (g *Generator) call(im Implant, t time.Time) connlog.Conn {
	vary := func(n int64) int64 {
		return int64(math.Max(1, float64(n)*(1+im.SizeJitter*(2*g.rng.Float64()-1))))
	}
	return connlog.Conn{Time: t, Src: im.Src, Dst: im.Dst, Host: im.Host, Port: im.Port, Proto: im.Proto, Service: im.Service,
		Duration: 0.05 + g.rng.Float64()*0.4, BytesOut: vary(im.Out), BytesIn: vary(im.In)}
}

func (g *Generator) ntpCall(h string, t time.Time) connlog.Conn {
	return connlog.Conn{Time: t, Src: h, Dst: "192.0.2.123", Port: 123, Proto: "udp", Service: "ntp", Duration: 0.02, BytesOut: 48, BytesIn: 48}
}

// browseGap is heavier during working hours and sparse at night.
func (g *Generator) browseGap(t time.Time) time.Duration {
	mean := 50 * time.Minute
	if h := t.Hour(); h >= 8 && h < 19 {
		mean = 9 * time.Minute
	}
	return time.Duration(g.rng.ExpFloat64()*float64(mean)) + 20*time.Second
}

func (g *Generator) session(h string, t time.Time) []connlog.Conn {
	site := sites[g.rng.IntN(len(sites))]
	var out []connlog.Conn
	for i := range 2 + g.rng.IntN(10) {
		port := 443
		svc := "ssl"
		if g.rng.IntN(8) == 0 {
			port, svc = 80, "http"
		}
		out = append(out, connlog.Conn{
			Time: t.Add(time.Duration(i*(1+g.rng.IntN(6))) * time.Second), Src: h, Dst: site.addr, Host: site.host,
			Port: port, Proto: "tcp", Service: svc, Duration: g.rng.Float64() * 8,
			BytesOut: int64(300 + g.rng.IntN(3000)), BytesIn: int64(2000 + g.rng.IntN(400000)),
		})
	}
	return out
}

const uidChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func (g *Generator) row(c connlog.Conn) string {
	uid := make([]byte, 18)
	uid[0] = 'C'
	for i := 1; i < len(uid); i++ {
		uid[i] = uidChars[g.rng.IntN(len(uidChars))]
	}
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	ts := float64(c.Time.UnixNano()) / 1e9
	return strings.Join([]string{
		fmt.Sprintf("%.6f", ts), string(uid), c.Src, fmt.Sprint(32768 + g.rng.IntN(28000)), c.Dst, fmt.Sprint(c.Port),
		c.Proto, dash(c.Service), fmt.Sprintf("%.6f", c.Duration), fmt.Sprint(c.BytesOut), fmt.Sprint(c.BytesIn),
		"SF", "T", "F", "0", "ShADadFf", "6", fmt.Sprint(c.BytesOut + 320), "6", fmt.Sprint(c.BytesIn + 320), "-", dash(c.Host),
	}, "\t")
}
