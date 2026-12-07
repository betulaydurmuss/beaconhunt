package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
	"github.com/betulaydurmuss/beaconhunt/internal/store"
)

func rows(n, from int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%d.0\tC%d\t10.0.0.5\t5000\t203.0.113.66\t443\ttcp\tssl\t0.2\t300\t900\tSF", 1764500000+(from+i)*60, i)
	}
	return out
}

func newServer(t *testing.T, token string) (*httptest.Server, *store.Store) {
	t.Helper()
	st := store.New(beacon.Defaults())
	if _, err := st.Load(strings.NewReader(strings.Join(rows(30, 0), "\n"))); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(New(Options{Store: st, Token: token, Heartbeat: 20 * time.Millisecond, Meta: Meta{Version: "test"}}))
	t.Cleanup(ts.Close)
	return ts, st
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if v != nil && res.StatusCode == http.StatusOK {
		if err := json.NewDecoder(res.Body).Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	return res
}

func TestAPI(t *testing.T) {
	ts, _ := newServer(t, "")
	var sum struct {
		Conns   int `json:"conns"`
		Beacons int `json:"beacons"`
	}
	res := get(t, ts.URL+"/api/summary", &sum)
	if res.StatusCode != 200 || sum.Conns != 30 || sum.Beacons != 1 {
		t.Fatalf("summary %d %+v", res.StatusCode, sum)
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("csp missing")
	}

	var bs []beacon.Beacon
	get(t, ts.URL+"/api/beacons?severity=high", &bs)
	if len(bs) != 1 || bs[0].Intervals != nil {
		t.Fatalf("list must omit intervals: %+v", bs)
	}
	var detail struct {
		ID        string    `json:"id"`
		Intervals []float64 `json:"intervals"`
		URLs      []string  `json:"technique_urls"`
		Recent    []any     `json:"recent"`
	}
	get(t, ts.URL+"/api/beacons/"+bs[0].ID, &detail)
	if detail.ID != bs[0].ID || len(detail.Intervals) != 29 || len(detail.Recent) != 30 || len(detail.URLs) == 0 {
		t.Fatalf("detail %+v", detail)
	}
	if res := get(t, ts.URL+"/api/beacons/nope", nil); res.StatusCode != 404 {
		t.Fatalf("missing: %d", res.StatusCode)
	}
	if res := get(t, ts.URL+"/api/beacons?severity=loud", nil); res.StatusCode != 400 {
		t.Fatalf("bad severity: %d", res.StatusCode)
	}

	var scope struct {
		Window float64       `json:"window"`
		Tracks []store.Track `json:"tracks"`
	}
	get(t, ts.URL+"/api/scope?n=3&window=10m", &scope)
	if scope.Window != 600 || len(scope.Tracks) != 1 || len(scope.Tracks[0].Times) != 11 {
		t.Fatalf("scope %+v", scope)
	}
	if res := get(t, ts.URL+"/api/scope?window=48h", nil); res.StatusCode != 400 {
		t.Fatalf("oversized window: %d", res.StatusCode)
	}
	var conns []any
	get(t, ts.URL+"/api/conns?limit=4", &conns)
	if len(conns) != 4 {
		t.Fatalf("conns %d", len(conns))
	}
	var tech struct {
		Techniques []any `json:"techniques"`
	}
	get(t, ts.URL+"/api/techniques", &tech)
	if len(tech.Techniques) == 0 {
		t.Fatal("techniques")
	}
}

func TestTokenGuard(t *testing.T) {
	ts, _ := newServer(t, "s3cret")
	if res := get(t, ts.URL+"/api/summary", nil); res.StatusCode != 401 {
		t.Fatalf("no token %d", res.StatusCode)
	}
	if res := get(t, ts.URL+"/api/summary?token=nope", nil); res.StatusCode != 401 {
		t.Fatalf("wrong token %d", res.StatusCode)
	}
	if res := get(t, ts.URL+"/api/summary?token=s3cret", nil); res.StatusCode != 200 {
		t.Fatalf("query token %d", res.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/summary", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("bearer %v %v", res, err)
	}
	_ = res.Body.Close()
	if res := get(t, ts.URL+"/healthz", nil); res.StatusCode != 200 {
		t.Fatal("healthz must stay open")
	}
}

func TestUIServed(t *testing.T) {
	ts, _ := newServer(t, "")
	for _, p := range []string{"/", "/app.js", "/viz.js", "/styles.css", "/favicon.svg"} {
		res := get(t, ts.URL+p, nil)
		if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: %d %q", p, res.StatusCode, res.Header.Get("Cache-Control"))
		}
	}
}

func TestStream(t *testing.T) {
	ts, st := newServer(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	sc := bufio.NewScanner(res.Body)
	want := []string{"event: hello", "event: update"}
	for sc.Scan() && len(want) > 0 {
		if sc.Text() == want[0] {
			if want[0] == "event: hello" {
				st.Ingest(rows(1, 30)...)
			}
			want = want[1:]
		}
	}
	if len(want) > 0 {
		t.Fatalf("missing %v (%v)", want, sc.Err())
	}
}
