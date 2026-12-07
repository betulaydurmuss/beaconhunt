// Package report aggregates connections and beacons into a summary and
// renders it as a table, JSON or Markdown.
package report

import (
	"math"
	"sort"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/attack"
	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
	"github.com/betulaydurmuss/beaconhunt/internal/connlog"
)

// Summary is the aggregate view of one analysis.
type Summary struct {
	Generated  time.Time      `json:"generated"`
	Lines      int            `json:"lines"`
	Conns      int            `json:"conns"`
	Pairs      int            `json:"pairs"`
	Candidates int            `json:"candidates"`
	Beacons    int            `json:"beacons"`
	From       time.Time      `json:"from"`
	To         time.Time      `json:"to"`
	Hosts      int            `json:"hosts"`
	Dests      int            `json:"dests"`
	BySeverity map[string]int `json:"by_severity"`
	// Risk is the best non-allowed beacon score scaled to 0-100.
	Risk int `json:"risk"`

	Timeline   []Bucket       `json:"timeline"`
	Rhythm     []Point        `json:"rhythm"`
	TopHosts   []HostStat     `json:"top_hosts"`
	TopDests   []DestStat     `json:"top_dests"`
	Ports      []PortStat     `json:"ports"`
	Techniques []TechniqueHit `json:"techniques"`
}

// Bucket is one slice of the traffic timeline.
type Bucket struct {
	Start  time.Time `json:"start"`
	Conns  int       `json:"conns"`
	Beacon int       `json:"beacon"`
}

// Point places one scored conversation on the period-jitter plane.
type Point struct {
	ID       string  `json:"id"`
	Src      string  `json:"src"`
	Dst      string  `json:"dst"`
	Port     int     `json:"port"`
	Period   float64 `json:"period"`
	Jitter   float64 `json:"jitter"`
	Score    float64 `json:"score"`
	Checkins int     `json:"checkins"`
	Beacon   bool    `json:"beacon"`
	Allowed  bool    `json:"allowed,omitempty"`
	Severity string  `json:"severity"`
}

// HostStat summarises one internal source.
type HostStat struct {
	Addr     string  `json:"addr"`
	Conns    int     `json:"conns"`
	Dests    int     `json:"dests"`
	Beacons  int     `json:"beacons"`
	MaxScore float64 `json:"max_score"`
	Worst    string  `json:"worst,omitempty"`
}

// DestStat summarises one destination.
type DestStat struct {
	Name     string   `json:"name"`
	Addrs    []string `json:"addrs"`
	Ports    []int    `json:"ports"`
	Conns    int      `json:"conns"`
	Sources  int      `json:"sources"`
	Beacons  int      `json:"beacons"`
	BytesOut int64    `json:"bytes_out"`
	BytesIn  int64    `json:"bytes_in"`
	Worst    string   `json:"worst,omitempty"`
}

// PortStat counts connections per destination port.
type PortStat struct {
	Port  int `json:"port"`
	Conns int `json:"conns"`
}

// TechniqueHit counts beacons per ATT&CK technique.
type TechniqueHit struct {
	attack.Technique
	Count    int    `json:"count"`
	Severity string `json:"severity,omitempty"`
}

// List limits.
const (
	maxRhythm = 600
	maxHosts  = 60
	maxDests  = 60
	maxPorts  = 8
	buckets   = 60
)

// Build aggregates one analysis. lines is the raw record count.
func Build(conns []connlog.Conn, res beacon.Result, lines int, now time.Time) Summary {
	s := Summary{
		Generated:  now,
		Lines:      lines,
		Conns:      len(conns),
		Pairs:      res.Pairs,
		Candidates: len(res.Candidates),
		Beacons:    len(res.Beacons),
		BySeverity: map[string]int{},
	}
	beaconKeys := map[string]beacon.Beacon{}
	for _, b := range res.Beacons {
		beaconKeys[b.Key] = b
		s.BySeverity[b.Severity.String()]++
		if !b.Allowed {
			s.Risk = max(s.Risk, int(math.Round(b.Score.Total*100)))
		}
	}

	hosts := map[string]*HostStat{}
	hostDests := map[string]map[string]bool{}
	dests := map[string]*DestStat{}
	destSrcs := map[string]map[string]bool{}
	ports := map[int]int{}
	for _, c := range conns {
		if s.From.IsZero() || c.Time.Before(s.From) {
			s.From = c.Time
		}
		if c.Time.After(s.To) {
			s.To = c.Time
		}
		h := hosts[c.Src]
		if h == nil {
			h = &HostStat{Addr: c.Src}
			hosts[c.Src] = h
			hostDests[c.Src] = map[string]bool{}
		}
		h.Conns++
		name := c.Dst
		if c.Host != "" {
			name = c.Host
		}
		hostDests[c.Src][name] = true
		d := dests[name]
		if d == nil {
			d = &DestStat{Name: name}
			dests[name] = d
			destSrcs[name] = map[string]bool{}
		}
		d.Conns++
		d.BytesOut += c.BytesOut
		d.BytesIn += c.BytesIn
		d.Addrs = addUnique(d.Addrs, c.Dst)
		d.Ports = addUniqueInt(d.Ports, c.Port)
		destSrcs[name][c.Src] = true
		ports[c.Port]++
	}

	for _, b := range res.Beacons {
		if b.Allowed {
			continue
		}
		if h := hosts[b.Src]; h != nil {
			h.Beacons++
			if b.Score.Total > h.MaxScore {
				h.MaxScore = b.Score.Total
				h.Worst = worse(h.Worst, b.Severity)
			}
		}
		if d := dests[b.Destination()]; d != nil {
			d.Beacons++
			d.Worst = worse(d.Worst, b.Severity)
		}
	}

	for addr, h := range hosts {
		h.Dests = len(hostDests[addr])
		s.TopHosts = append(s.TopHosts, *h)
	}
	sort.Slice(s.TopHosts, func(i, j int) bool {
		a, b := s.TopHosts[i], s.TopHosts[j]
		if a.MaxScore != b.MaxScore {
			return a.MaxScore > b.MaxScore
		}
		if a.Conns != b.Conns {
			return a.Conns > b.Conns
		}
		return a.Addr < b.Addr
	})
	s.Hosts = len(s.TopHosts)
	s.TopHosts = s.TopHosts[:min(len(s.TopHosts), maxHosts)]

	for name, d := range dests {
		d.Sources = len(destSrcs[name])
		s.TopDests = append(s.TopDests, *d)
	}
	sort.Slice(s.TopDests, func(i, j int) bool {
		a, b := s.TopDests[i], s.TopDests[j]
		if ra, rb := rank(a.Worst), rank(b.Worst); ra != rb {
			return ra > rb
		}
		if a.Conns != b.Conns {
			return a.Conns > b.Conns
		}
		return a.Name < b.Name
	})
	s.Dests = len(s.TopDests)
	s.TopDests = s.TopDests[:min(len(s.TopDests), maxDests)]

	for p, n := range ports {
		s.Ports = append(s.Ports, PortStat{p, n})
	}
	sort.Slice(s.Ports, func(i, j int) bool {
		if s.Ports[i].Conns != s.Ports[j].Conns {
			return s.Ports[i].Conns > s.Ports[j].Conns
		}
		return s.Ports[i].Port < s.Ports[j].Port
	})
	s.Ports = s.Ports[:min(len(s.Ports), maxPorts)]

	for _, b := range res.Candidates[:min(len(res.Candidates), maxRhythm)] {
		_, isBeacon := beaconKeys[b.Key]
		s.Rhythm = append(s.Rhythm, Point{
			ID: b.ID, Src: b.Src, Dst: b.Destination(), Port: b.Port, Period: b.Period, Jitter: b.Jitter,
			Score: b.Score.Total, Checkins: b.Checkins, Beacon: isBeacon, Allowed: b.Allowed, Severity: b.Severity.String(),
		})
	}

	hits := map[string]*TechniqueHit{}
	for _, b := range res.Beacons {
		if b.Allowed {
			continue
		}
		for _, t := range b.Techniques {
			h := hits[t.ID]
			if h == nil {
				h = &TechniqueHit{Technique: t}
				hits[t.ID] = h
			}
			h.Count++
			h.Severity = worse(h.Severity, b.Severity)
		}
	}
	for _, t := range attack.All() {
		if h := hits[t.ID]; h != nil {
			s.Techniques = append(s.Techniques, *h)
		} else {
			s.Techniques = append(s.Techniques, TechniqueHit{Technique: t})
		}
	}

	s.Timeline = timeline(conns, beaconKeys, s.From, s.To)
	return s
}

func timeline(conns []connlog.Conn, beacons map[string]beacon.Beacon, from, to time.Time) []Bucket {
	if len(conns) == 0 {
		return nil
	}
	step := to.Sub(from) / buckets
	for _, d := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 24 * time.Hour} {
		if step <= d {
			step = d
			break
		}
	}
	start := from.Truncate(step)
	n := int(to.Sub(start)/step) + 1
	out := make([]Bucket, n)
	for i := range out {
		out[i].Start = start.Add(time.Duration(i) * step)
	}
	for _, c := range conns {
		i := int(c.Time.Sub(start) / step)
		if i < 0 || i >= n {
			continue
		}
		out[i].Conns++
		if b, ok := beacons[c.Key()]; ok && !b.Allowed {
			out[i].Beacon++
		}
	}
	return out
}

func rank(name string) int {
	if name == "" {
		return -1
	}
	s, _ := beacon.ParseSeverity(name)
	return int(s)
}

func worse(cur string, s beacon.Severity) string {
	if rank(cur) >= int(s) {
		return cur
	}
	return s.String()
}

func addUnique(xs []string, x string) []string {
	for _, v := range xs {
		if v == x {
			return xs
		}
	}
	if len(xs) >= 8 {
		return xs
	}
	return append(xs, x)
}

func addUniqueInt(xs []int, x int) []int {
	for _, v := range xs {
		if v == x {
			return xs
		}
	}
	if len(xs) >= 8 {
		return xs
	}
	return append(xs, x)
}
