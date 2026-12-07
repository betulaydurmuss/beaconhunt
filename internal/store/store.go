// Package store keeps the connections the panel serves, re-scores them
// on a schedule and fans updates out to subscribers.
package store

import (
	"context"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
	"github.com/betulaydurmuss/beaconhunt/internal/connlog"
	"github.com/betulaydurmuss/beaconhunt/internal/report"
)

// DefaultMax bounds how many connections the store keeps.
const DefaultMax = 400_000

// Update is pushed to subscribers. Live connections arrive as soon as
// they are ingested; analysis fields are set after a re-score.
type Update struct {
	Conns    []connlog.Conn  `json:"conns,omitempty"`
	New      []beacon.Beacon `json:"new_beacons,omitempty"`
	Analyzed bool            `json:"analyzed,omitempty"`
	Beacons  int             `json:"beacons"`
	Risk     int             `json:"risk"`
}

// Filter narrows Conns.
type Filter struct {
	Src   string
	Dst   string
	Key   string
	Limit int
}

// Store is safe for concurrent use.
type Store struct {
	mu      sync.RWMutex
	reader  *connlog.Reader
	cfg     beacon.Config
	max     int
	conns   []connlog.Conn
	lines   int
	dirty   bool
	result  beacon.Result
	summary report.Summary
	seen    map[string]bool
	subs    map[chan Update]struct{}
	now     func() time.Time
}

// New returns an empty store.
func New(cfg beacon.Config) *Store {
	s := &Store{
		reader: connlog.NewReader(),
		cfg:    cfg,
		max:    DefaultMax,
		seen:   map[string]bool{},
		subs:   map[chan Update]struct{}{},
		now:    time.Now,
	}
	s.summary = report.Build(nil, beacon.Result{}, 0, s.now())
	return s
}

// Load parses everything in r and scores it without notifying anyone.
func (s *Store) Load(r io.Reader) (connlog.Stats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs, st, err := s.reader.All(r)
	s.lines += st.Lines
	s.append(cs)
	s.analyze()
	return st, err
}

// Ingest parses lines, stores the connections and tells subscribers.
// Scoring waits for the next Analyze.
func (s *Store) Ingest(lines ...string) int {
	s.mu.Lock()
	var cs []connlog.Conn
	for _, l := range lines {
		c, ok := s.reader.Line(l)
		if !ok {
			continue
		}
		s.lines++
		cs = append(cs, c)
	}
	if len(cs) > 0 {
		s.append(cs)
		s.dirty = true
	}
	u := Update{Conns: cs, Beacons: len(s.result.Beacons), Risk: s.summary.Risk}
	s.mu.Unlock()
	if len(cs) > 0 {
		s.broadcast(u)
	}
	return len(cs)
}

// Analyze re-scores if anything arrived since the last run and reports
// whether it did.
func (s *Store) Analyze() bool {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return false
	}
	fresh := s.analyze()
	u := Update{New: fresh, Analyzed: true, Beacons: len(s.result.Beacons), Risk: s.summary.Risk}
	s.mu.Unlock()
	s.broadcast(u)
	return true
}

// Run calls Analyze every interval until ctx ends.
func (s *Store) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Analyze()
		}
	}
}

// Subscribe returns a channel of updates and a function that ends it.
func (s *Store) Subscribe() (<-chan Update, func()) {
	ch := make(chan Update, 64)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			s.mu.Unlock()
			close(ch)
		})
	}
}

// Snapshot returns the current summary and beacons.
func (s *Store) Snapshot() (report.Summary, []beacon.Beacon) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.summary, s.result.Beacons
}

// Beacon looks a scored conversation up by ID, beacon or not.
func (s *Store) Beacon(id string) (beacon.Beacon, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, b := range s.result.Candidates {
		if b.ID == id {
			return b, true
		}
	}
	return beacon.Beacon{}, false
}

// Conns returns matching connections, newest first.
func (s *Store) Conns(f Filter) []connlog.Conn {
	if f.Limit <= 0 {
		f.Limit = 200
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]connlog.Conn, 0, min(f.Limit, len(s.conns)))
	for i := len(s.conns) - 1; i >= 0 && len(out) < f.Limit; i-- {
		c := s.conns[i]
		if (f.Src == "" || c.Src == f.Src) && (f.Dst == "" || c.Dst == f.Dst || c.Host == f.Dst) && (f.Key == "" || c.Key() == f.Key) {
			out = append(out, c)
		}
	}
	return out
}

// Track is the recent call times of one conversation, for the scope.
type Track struct {
	ID       string      `json:"id"`
	Key      string      `json:"key"`
	Src      string      `json:"src"`
	Dst      string      `json:"dst"`
	Port     int         `json:"port"`
	Period   float64     `json:"period"`
	Score    float64     `json:"score"`
	Severity string      `json:"severity"`
	Allowed  bool        `json:"allowed,omitempty"`
	Times    []time.Time `json:"times"`
}

// Scope returns the n best non-allowlisted beacons with their call times
// in the window that ends at the newest connection.
func (s *Store) Scope(n int, window time.Duration) (time.Time, []Track) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.conns) == 0 {
		return s.now(), nil
	}
	end := s.conns[len(s.conns)-1].Time
	start := end.Add(-window)
	var tracks []Track
	idx := map[string]int{}
	for _, b := range s.result.Beacons {
		if len(tracks) >= n {
			break
		}
		if b.Allowed {
			continue
		}
		idx[b.Key] = len(tracks)
		tracks = append(tracks, Track{ID: b.ID, Key: b.Key, Src: b.Src, Dst: b.Destination(), Port: b.Port,
			Period: b.Period, Score: b.Score.Total, Severity: b.Severity.String(), Allowed: b.Allowed, Times: []time.Time{}})
	}
	for i := len(s.conns) - 1; i >= 0 && !s.conns[i].Time.Before(start); i-- {
		if j, ok := idx[s.conns[i].Key()]; ok {
			tracks[j].Times = append(tracks[j].Times, s.conns[i].Time)
		}
	}
	for i := range tracks {
		sort.Slice(tracks[i].Times, func(a, b int) bool { return tracks[i].Times[a].Before(tracks[i].Times[b]) })
	}
	return end, tracks
}

func (s *Store) broadcast(u Update) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- u:
		default: // a slow client misses an update rather than stalling ingest
		}
	}
}

func (s *Store) append(cs []connlog.Conn) {
	// Records usually arrive in order; sort only the new tail when not.
	start := len(s.conns)
	s.conns = append(s.conns, cs...)
	if start > 0 && len(cs) > 0 && cs[0].Time.Before(s.conns[start-1].Time) || !sort.SliceIsSorted(cs, func(i, j int) bool { return cs[i].Time.Before(cs[j].Time) }) {
		sort.SliceStable(s.conns, func(i, j int) bool { return s.conns[i].Time.Before(s.conns[j].Time) })
	}
	if over := len(s.conns) - s.max; over > 0 {
		s.conns = append(s.conns[:0:0], s.conns[over:]...)
	}
}

// analyze must run with the write lock held. It returns beacons that
// were not reported before.
func (s *Store) analyze() []beacon.Beacon {
	s.result = beacon.Analyze(s.conns, s.cfg)
	s.summary = report.Build(s.conns, s.result, s.lines, s.now())
	s.dirty = false
	var fresh []beacon.Beacon
	for _, b := range s.result.Beacons {
		if !s.seen[b.ID] {
			s.seen[b.ID] = true
			b.Intervals = nil // subscribers get the headline, not the history
			fresh = append(fresh, b)
		}
	}
	return fresh
}
