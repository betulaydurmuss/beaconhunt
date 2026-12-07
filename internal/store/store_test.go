package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
)

const base = 1764500000

func rows(n, from int, dst string, every int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%d.000000\tC%d\t10.0.0.5\t5000\t%s\t443\ttcp\tssl\t0.2\t300\t900\tSF", base+(from+i)*every, i, dst)
	}
	return out
}

func TestLoadScoresImmediately(t *testing.T) {
	s := New(beacon.Defaults())
	st, err := s.Load(strings.NewReader(strings.Join(rows(30, 0, "203.0.113.66", 60), "\n")))
	if err != nil || st.Matched != 30 {
		t.Fatalf("%+v %v", st, err)
	}
	sum, bs := s.Snapshot()
	if sum.Conns != 30 || len(bs) != 1 {
		t.Fatalf("summary %d beacons %d", sum.Conns, len(bs))
	}
	if _, ok := s.Beacon(bs[0].ID); !ok {
		t.Fatal("lookup by id")
	}
}

func TestIngestThenAnalyze(t *testing.T) {
	s := New(beacon.Defaults())
	ch, cancel := s.Subscribe()
	defer cancel()

	if s.Ingest("#close\t2026-11-30-00-00-00") != 0 {
		t.Fatal("header counted as a connection")
	}
	s.Ingest(rows(20, 0, "203.0.113.66", 60)...)
	if u := <-ch; len(u.Conns) != 20 || u.Analyzed {
		t.Fatalf("ingest update %+v", u)
	}
	if _, bs := s.Snapshot(); len(bs) != 0 {
		t.Fatal("scoring must wait for Analyze")
	}
	if !s.Analyze() {
		t.Fatal("dirty store should analyze")
	}
	u := <-ch
	if !u.Analyzed || len(u.New) != 1 || u.Beacons != 1 || u.Risk == 0 {
		t.Fatalf("analyze update %+v", u)
	}
	if s.Analyze() {
		t.Fatal("clean store must not re-score")
	}
	s.Ingest(rows(1, 20, "203.0.113.66", 60)...)
	<-ch
	s.Analyze()
	if u := <-ch; len(u.New) != 0 {
		t.Fatalf("known beacon reported as new: %+v", u.New)
	}
}

func TestConnsFilterAndOrder(t *testing.T) {
	s := New(beacon.Defaults())
	s.Ingest(rows(5, 0, "203.0.113.66", 60)...)
	s.Ingest(rows(3, 0, "192.0.2.9", 61)...)
	got := s.Conns(Filter{Dst: "203.0.113.66", Limit: 2})
	if len(got) != 2 || !got[0].Time.After(got[1].Time) {
		t.Fatalf("%+v", got)
	}
	if n := len(s.Conns(Filter{Key: "10.0.0.5>192.0.2.9:443"})); n != 3 {
		t.Fatalf("key filter %d", n)
	}
}

func TestOutOfOrderIngestIsSorted(t *testing.T) {
	s := New(beacon.Defaults())
	s.Ingest(rows(3, 10, "203.0.113.66", 60)...)
	s.Ingest(rows(3, 0, "203.0.113.66", 60)...)
	all := s.Conns(Filter{Limit: 10})
	for i := 1; i < len(all); i++ {
		if all[i].Time.After(all[i-1].Time) {
			t.Fatal("conns must stay time ordered")
		}
	}
}

func TestScope(t *testing.T) {
	s := New(beacon.Defaults())
	s.Ingest(rows(40, 0, "203.0.113.66", 60)...)
	s.Analyze()
	end, tracks := s.Scope(5, 10*time.Minute)
	if len(tracks) != 1 || len(tracks[0].Times) != 11 {
		t.Fatalf("tracks %+v", tracks)
	}
	if !end.Equal(time.Unix(base+39*60, 0)) {
		t.Fatalf("end %v", end)
	}
}

func TestMaxAndRun(t *testing.T) {
	s := New(beacon.Defaults())
	s.max = 10
	s.Ingest(rows(25, 0, "203.0.113.66", 60)...)
	if n := len(s.Conns(Filter{Limit: 100})); n != 10 {
		t.Fatalf("bound %d", n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, 5*time.Millisecond); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.RLock()
		dirty := s.dirty
		s.mu.RUnlock()
		if !dirty {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run never analyzed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}
