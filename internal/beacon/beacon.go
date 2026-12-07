// Package beacon scores conversations for the regular rhythm of malware
// checking in with its command and control server.
//
// Each source-to-destination conversation is reduced to check-ins (calls
// less than a second apart are merged). Four robust measures are then
// combined into a score between 0 and 1:
//
//   - skew: how symmetric the gaps between check-ins are (Bowley skewness)
//   - dispersion: how tight the gaps are around their median (MAD / median)
//   - coverage: how evenly check-ins cover the observed span
//   - size: how uniform the bytes sent per check-in are
//
// Jitter added by an implant spreads the gaps but keeps them symmetric,
// so skew and coverage still hold when dispersion drops.
package beacon

import (
	"fmt"
	"hash/fnv"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/allow"
	"github.com/betulaydurmuss/beaconhunt/internal/attack"
	"github.com/betulaydurmuss/beaconhunt/internal/connlog"
	"github.com/betulaydurmuss/beaconhunt/internal/stats"
)

// Config tunes the analysis.
type Config struct {
	// MinCheckins is how many check-ins a conversation needs to be scored.
	MinCheckins int `json:"min_checkins"`
	// MinScore is the lowest total score reported as a beacon.
	MinScore float64 `json:"min_score"`
	// MinPeriod drops conversations that are really streams.
	MinPeriod time.Duration `json:"min_period"`
	// Merge folds calls closer together than this into one check-in.
	Merge time.Duration `json:"merge"`
	// Allow marks expected periodic destinations; they are kept but
	// reported at info level.
	Allow *allow.List `json:"-"`
	// KeepIntervals bounds the gap history stored per beacon.
	KeepIntervals int `json:"keep_intervals"`
}

// Defaults returns the tuning used when nothing else is configured.
func Defaults() Config {
	return Config{
		MinCheckins:   12,
		MinScore:      0.6,
		MinPeriod:     10 * time.Second,
		Merge:         time.Second,
		KeepIntervals: 400,
	}
}

// Weights of each measure in the total.
const (
	wSkew       = 0.20
	wDispersion = 0.35
	wCoverage   = 0.25
	wSize       = 0.20
)

// Scores breaks the total down.
type Scores struct {
	Skew       float64 `json:"skew"`
	Dispersion float64 `json:"dispersion"`
	Coverage   float64 `json:"coverage"`
	Size       float64 `json:"size"`
	Total      float64 `json:"total"`
}

// Beacon is one scored conversation.
type Beacon struct {
	ID         string             `json:"id"`
	Key        string             `json:"key"`
	Src        string             `json:"src"`
	Dst        string             `json:"dst"`
	Host       string             `json:"host,omitempty"`
	Port       int                `json:"port"`
	Proto      string             `json:"proto,omitempty"`
	Service    string             `json:"service,omitempty"`
	Count      int                `json:"count"`
	Checkins   int                `json:"checkins"`
	First      time.Time          `json:"first"`
	Last       time.Time          `json:"last"`
	Period     float64            `json:"period"`
	Jitter     float64            `json:"jitter"`
	BytesOut   float64            `json:"bytes_out"`
	BytesIn    float64            `json:"bytes_in"`
	Score      Scores             `json:"score"`
	Severity   Severity           `json:"severity"`
	Allowed    bool               `json:"allowed,omitempty"`
	Techniques []attack.Technique `json:"techniques"`
	Summary    string             `json:"summary"`
	Intervals  []float64          `json:"intervals,omitempty"`
}

// Destination is the host name if known, else the address.
func (b Beacon) Destination() string {
	if b.Host != "" {
		return b.Host
	}
	return b.Dst
}

// Result is one analysis run.
type Result struct {
	// Beacons scored at or above MinScore, best first.
	Beacons []Beacon
	// Candidates is every conversation that had enough check-ins,
	// including the ones below MinScore.
	Candidates []Beacon
	// Pairs is the number of distinct conversations seen.
	Pairs int
}

// Analyze scores every conversation in conns.
func Analyze(conns []connlog.Conn, cfg Config) Result {
	groups := map[string][]connlog.Conn{}
	for _, c := range conns {
		k := c.Key()
		groups[k] = append(groups[k], c)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	res := Result{Pairs: len(groups)}
	for _, k := range keys {
		b, ok := score(k, groups[k], cfg)
		if !ok {
			continue
		}
		res.Candidates = append(res.Candidates, b)
		if b.Score.Total >= cfg.MinScore {
			res.Beacons = append(res.Beacons, b)
		}
	}
	order := func(bs []Beacon) {
		sort.SliceStable(bs, func(i, j int) bool {
			if bs[i].Allowed != bs[j].Allowed {
				return !bs[i].Allowed
			}
			return bs[i].Score.Total > bs[j].Score.Total
		})
	}
	order(res.Beacons)
	order(res.Candidates)
	return res
}

type checkin struct {
	at    float64
	bytes float64
	in    float64
}

func score(key string, cs []connlog.Conn, cfg Config) (Beacon, bool) {
	if len(cs) < cfg.MinCheckins {
		return Beacon{}, false
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].Time.Before(cs[j].Time) })

	merge := cfg.Merge.Seconds()
	var ins []checkin
	for _, c := range cs {
		t := float64(c.Time.UnixNano()) / 1e9
		if n := len(ins); n > 0 && t-ins[n-1].at < merge {
			ins[n-1].bytes += float64(c.BytesOut)
			ins[n-1].in += float64(c.BytesIn)
			continue
		}
		ins = append(ins, checkin{at: t, bytes: float64(c.BytesOut), in: float64(c.BytesIn)})
	}
	if len(ins) < cfg.MinCheckins {
		return Beacon{}, false
	}

	times := make([]float64, len(ins))
	sizes := make([]float64, len(ins))
	recv := make([]float64, len(ins))
	for i, c := range ins {
		times[i], sizes[i], recv[i] = c.at, c.bytes, c.in
	}
	gaps := stats.Diffs(times)
	sorted := stats.Sorted(gaps)
	period := stats.Quantile(sorted, 0.5)
	if period < cfg.MinPeriod.Seconds() {
		return Beacon{}, false
	}
	mad := stats.MAD(gaps)

	sc := Scores{
		Skew:       stats.Clamp01(1 - math.Abs(stats.Bowley(sorted))),
		Dispersion: stats.Clamp01(1 - mad/period),
		Coverage:   coverage(times, period),
		Size:       uniformity(sizes),
	}
	sc.Total = round(wSkew*sc.Skew + wDispersion*sc.Dispersion + wCoverage*sc.Coverage + wSize*sc.Size)
	sc.Skew, sc.Dispersion, sc.Coverage, sc.Size = round(sc.Skew), round(sc.Dispersion), round(sc.Coverage), round(sc.Size)

	first, last := cs[0], cs[len(cs)-1]
	b := Beacon{
		Key:      key,
		Src:      first.Src,
		Dst:      last.Dst,
		Host:     last.Host,
		Port:     first.Port,
		Proto:    first.Proto,
		Service:  firstNonEmpty(cs),
		Count:    len(cs),
		Checkins: len(ins),
		First:    first.Time,
		Last:     last.Time,
		Period:   round(period),
		Jitter:   round(mad / period),
		BytesOut: stats.Median(sizes),
		BytesIn:  stats.Median(recv),
		Score:    sc,
		Severity: severityFor(sc.Total),
	}
	if cfg.Allow.Match(b.Dst, b.Host, b.Port) {
		b.Allowed = true
		b.Severity = Info
	}
	b.Techniques = techniques(b)
	keep := cfg.KeepIntervals
	if keep <= 0 {
		keep = len(gaps)
	}
	b.Intervals = slices.Clone(gaps[max(0, len(gaps)-keep):])
	for i := range b.Intervals {
		b.Intervals[i] = round(b.Intervals[i])
	}
	b.ID = id(key)
	b.Summary = fmt.Sprintf("%s calls %s:%d every %s, jitter %.0f%%, %d check-ins",
		b.Src, b.Destination(), b.Port, Human(period), b.Jitter*100, b.Checkins)
	return b, true
}

// coverage is the share of period-sized buckets across the span that
// hold at least one check-in.
func coverage(times []float64, period float64) float64 {
	bucket := math.Max(2*period, 60)
	span := times[len(times)-1] - times[0]
	n := int(span/bucket) + 1
	seen := map[int]bool{}
	for _, t := range times {
		seen[int((t-times[0])/bucket)] = true
	}
	return stats.Clamp01(float64(len(seen)) / float64(n))
}

// uniformity scores how alike a set of sizes is, from 0 to 1.
func uniformity(sizes []float64) float64 {
	sorted := stats.Sorted(sizes)
	med := stats.Quantile(sorted, 0.5)
	mad := stats.MAD(sizes)
	disp := 1.0
	if med > 0 {
		disp = stats.Clamp01(1 - mad/med)
	} else if mad > 0 {
		disp = 0
	}
	return (stats.Clamp01(1-math.Abs(stats.Bowley(sorted))) + disp) / 2
}

var webPorts = map[int]bool{80: true, 443: true, 8080: true, 8443: true}

func techniques(b Beacon) []attack.Technique {
	var out []attack.Technique
	switch {
	case b.Port == 53 || b.Service == "dns":
		out = append(out, attack.MustLookup("T1071.004"))
	case webPorts[b.Port] || b.Service == "http" || b.Service == "ssl" || b.Host != "":
		out = append(out, attack.MustLookup("T1071.001"))
	default:
		out = append(out, attack.MustLookup("T1071"))
	}
	if b.Port == 443 || b.Port == 8443 || b.Service == "ssl" {
		out = append(out, attack.MustLookup("T1573"))
	}
	if (b.Service == "http" || b.Service == "ssl") && !webPorts[b.Port] {
		out = append(out, attack.MustLookup("T1571"))
	}
	if b.BytesOut >= 4096 && b.BytesOut > 2*b.BytesIn {
		out = append(out, attack.MustLookup("T1029"), attack.MustLookup("T1041"))
	}
	return out
}

// Human formats a period in seconds.
func Human(sec float64) string {
	d := time.Duration(sec * float64(time.Second)).Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		if s := int(d.Seconds()) % 60; s != 0 {
			return fmt.Sprintf("%dm%02ds", int(d.Minutes()), s)
		}
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%.1fh", d.Hours())
	}
}

func firstNonEmpty(cs []connlog.Conn) string {
	for _, c := range cs {
		if c.Service != "" {
			return c.Service
		}
	}
	return ""
}

func id(key string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	return fmt.Sprintf("%016x", h.Sum64())[:10]
}

func round(v float64) float64 { return math.Round(v*1000) / 1000 }
