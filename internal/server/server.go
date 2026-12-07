// Package server hosts the panel: a JSON API, a server-sent event stream
// and the embedded single-page UI.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/attack"
	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
	"github.com/betulaydurmuss/beaconhunt/internal/connlog"
	"github.com/betulaydurmuss/beaconhunt/internal/store"
)

// Meta describes the running instance to the panel.
type Meta struct {
	Version string    `json:"version"`
	Started time.Time `json:"started"`
	Mode    string    `json:"mode"`
	Live    bool      `json:"live"`
	Inputs  []string  `json:"inputs"`
	Allow   int       `json:"allow_entries"`
	Config  any       `json:"config"`
}

// Options configure New.
type Options struct {
	Store *store.Store
	Log   *slog.Logger
	// Token, when set, must accompany every API request as a bearer token
	// or a token query parameter.
	Token     string
	Meta      Meta
	Heartbeat time.Duration
}

// Server is an http.Handler.
type Server struct {
	opt Options
	mux *http.ServeMux
}

// New wires the routes.
func New(opt Options) *Server {
	if opt.Heartbeat <= 0 {
		opt.Heartbeat = 15 * time.Second
	}
	s := &Server{opt: opt, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	s.mux.Handle("GET /api/meta", s.guard(s.meta))
	s.mux.Handle("GET /api/summary", s.guard(s.summary))
	s.mux.Handle("GET /api/beacons", s.guard(s.beacons))
	s.mux.Handle("GET /api/beacons/{id}", s.guard(s.beacon))
	s.mux.Handle("GET /api/conns", s.guard(s.conns))
	s.mux.Handle("GET /api/scope", s.guard(s.scope))
	s.mux.Handle("GET /api/techniques", s.guard(s.techniques))
	s.mux.Handle("GET /api/stream", s.guard(s.stream))
	s.mux.Handle("GET /", uiHandler())
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	start := time.Now()
	s.mux.ServeHTTP(w, r)
	if s.opt.Log != nil && r.URL.Path != "/api/stream" {
		s.opt.Log.Debug("http", "method", r.Method, "path", r.URL.Path, "took", time.Since(start))
	}
}

func (s *Server) guard(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Token != "" {
			got := r.URL.Query().Get("token")
			if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
				got = v
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.opt.Token)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="beaconhunt"`)
				writeError(w, http.StatusUnauthorized, "missing or wrong token")
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	})
}

func (s *Server) meta(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.opt.Meta)
}

func (s *Server) summary(w http.ResponseWriter, _ *http.Request) {
	sum, _ := s.opt.Store.Snapshot()
	writeJSON(w, http.StatusOK, sum)
}

// beacons lists beacons without their interval history, which only the
// detail view needs.
func (s *Server) beacons(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	floor := beacon.Info
	if v := q.Get("severity"); v != "" {
		var err error
		if floor, err = beacon.ParseSeverity(v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	src := q.Get("src")
	_, all := s.opt.Store.Snapshot()
	out := []beacon.Beacon{}
	for _, b := range all {
		if b.Severity < floor || (src != "" && b.Src != src) {
			continue
		}
		b.Intervals = nil
		out = append(out, b)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) beacon(w http.ResponseWriter, r *http.Request) {
	b, ok := s.opt.Store.Beacon(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such conversation")
		return
	}
	urls := make([]string, len(b.Techniques))
	for i, t := range b.Techniques {
		urls[i] = t.URL()
	}
	writeJSON(w, http.StatusOK, struct {
		beacon.Beacon
		URLs   []string       `json:"technique_urls"`
		Recent []connlog.Conn `json:"recent"`
	}{b, urls, s.opt.Store.Conns(store.Filter{Key: b.Key, Limit: 120})})
}

func (s *Server) conns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	writeJSON(w, http.StatusOK, s.opt.Store.Conns(store.Filter{
		Src:   q.Get("src"),
		Dst:   q.Get("dst"),
		Limit: min(max(limit, 0), 2000),
	}))
}

func (s *Server) scope(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	n, _ := strconv.Atoi(q.Get("n"))
	n = min(max(n, 1), 40)
	if q.Get("n") == "" {
		n = 12
	}
	window := 15 * time.Minute
	if v := q.Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 || d > 24*time.Hour {
			writeError(w, http.StatusBadRequest, "window must be a duration up to 24h")
			return
		}
		window = d
	}
	end, tracks := s.opt.Store.Scope(n, window)
	if tracks == nil {
		tracks = []store.Track{}
	}
	writeJSON(w, http.StatusOK, struct {
		End    time.Time     `json:"end"`
		Window float64       `json:"window"`
		Tracks []store.Track `json:"tracks"`
	}{end, window.Seconds(), tracks})
}

func (s *Server) techniques(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Tactics    []string           `json:"tactics"`
		Techniques []attack.Technique `json:"techniques"`
	}{attack.Tactics, attack.All()})
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")

	updates, cancel := s.opt.Store.Subscribe()
	defer cancel()
	_, bs := s.opt.Store.Snapshot()
	if err := sse(w, "hello", map[string]int{"beacons": len(bs)}); err != nil {
		return
	}
	fl.Flush()

	beat := time.NewTicker(s.opt.Heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			if _, err := fmt.Fprint(w, ": beat\n\n"); err != nil {
				return
			}
		case u, ok := <-updates:
			if !ok {
				return
			}
			if err := sse(w, "update", u); err != nil {
				return
			}
		}
		fl.Flush()
	}
}

func sse(w http.ResponseWriter, event string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
