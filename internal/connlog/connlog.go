// Package connlog reads connection records from Zeek conn.log (TSV or
// JSON) and Squid native access.log into a common shape.
package connlog

import (
	"bufio"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Conn is one outbound connection or proxied request.
type Conn struct {
	Time     time.Time `json:"time"`
	Src      string    `json:"src"`
	Dst      string    `json:"dst"`
	Port     int       `json:"port"`
	Proto    string    `json:"proto"`
	Service  string    `json:"service,omitempty"`
	Host     string    `json:"host,omitempty"`
	Duration float64   `json:"duration"`
	BytesOut int64     `json:"bytes_out"`
	BytesIn  int64     `json:"bytes_in"`
}

// Key identifies the conversation a connection belongs to. A proxy or
// TLS host name is preferred over the address, because one C2 domain may
// rotate through many addresses.
func (c Conn) Key() string {
	dst := c.Dst
	if c.Host != "" {
		dst = c.Host
	}
	return c.Src + ">" + dst + ":" + strconv.Itoa(c.Port)
}

// Stats counts what a read saw.
type Stats struct {
	Lines   int `json:"lines"`
	Matched int `json:"matched"`
	Skipped int `json:"skipped"`
}

// Reader parses lines. It remembers the field layout from a Zeek TSV
// header, so header and rows can arrive in separate calls.
type Reader struct {
	fields map[string]int
	sep    string
}

// NewReader returns a reader that knows the default Zeek conn.log layout,
// so header-less TSV rows still parse.
func NewReader() *Reader {
	r := &Reader{sep: "\t"}
	r.setFields(strings.Split(DefaultFields, " "))
	return r
}

// DefaultFields is the column order Zeek writes for conn.log.
const DefaultFields = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents"

func (r *Reader) setFields(names []string) {
	r.fields = make(map[string]int, len(names))
	for i, n := range names {
		r.fields[n] = i
	}
}

// Line parses one line. Headers and comments update state and report false.
func (r *Reader) Line(line string) (Conn, bool) {
	line = strings.TrimRight(line, "\r\n")
	switch {
	case line == "":
		return Conn{}, false
	case strings.HasPrefix(line, "#"):
		r.header(line)
		return Conn{}, false
	case line[0] == '{':
		return zeekJSON(line)
	case strings.Contains(line, "\t"):
		return r.zeekTSV(line)
	default:
		return squid(line)
	}
}

// All parses every line of rd.
func (r *Reader) All(rd io.Reader) ([]Conn, Stats, error) {
	var (
		out []Conn
		st  Stats
	)
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			r.header(line)
			continue
		}
		st.Lines++
		c, ok := r.Line(line)
		if !ok {
			st.Skipped++
			continue
		}
		st.Matched++
		out = append(out, c)
	}
	return out, st, sc.Err()
}

func (r *Reader) header(line string) {
	switch {
	case strings.HasPrefix(line, "#separator "):
		v := strings.TrimPrefix(line, "#separator ")
		if s, err := strconv.Unquote(`"` + v + `"`); err == nil && s != "" {
			r.sep = s
		}
	case strings.HasPrefix(line, "#fields"):
		parts := strings.Split(line, r.sep)
		if len(parts) == 1 {
			parts = strings.Fields(line)
		}
		r.setFields(parts[1:])
	}
}

func (r *Reader) zeekTSV(line string) (Conn, bool) {
	cols := strings.Split(line, r.sep)
	get := func(name string) string {
		i, ok := r.fields[name]
		if !ok || i >= len(cols) || cols[i] == "-" || cols[i] == "(empty)" {
			return ""
		}
		return cols[i]
	}
	ts, err := epoch(get("ts"))
	if err != nil {
		return Conn{}, false
	}
	c := Conn{
		Time:    ts,
		Src:     get("id.orig_h"),
		Dst:     get("id.resp_h"),
		Proto:   get("proto"),
		Service: get("service"),
	}
	c.Port, _ = strconv.Atoi(get("id.resp_p"))
	c.Duration, _ = strconv.ParseFloat(get("duration"), 64)
	c.BytesOut, _ = strconv.ParseInt(get("orig_bytes"), 10, 64)
	c.BytesIn, _ = strconv.ParseInt(get("resp_bytes"), 10, 64)
	if h := get("server_name"); h != "" {
		c.Host = h
	}
	return c, valid(c)
}

func zeekJSON(line string) (Conn, bool) {
	var rec struct {
		TS       json.RawMessage `json:"ts"`
		Src      string          `json:"id.orig_h"`
		Dst      string          `json:"id.resp_h"`
		Port     int             `json:"id.resp_p"`
		Proto    string          `json:"proto"`
		Service  string          `json:"service"`
		Duration float64         `json:"duration"`
		Out      int64           `json:"orig_bytes"`
		In       int64           `json:"resp_bytes"`
		SNI      string          `json:"server_name"`
	}
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return Conn{}, false
	}
	var ts time.Time
	var num float64
	var str string
	switch {
	case json.Unmarshal(rec.TS, &num) == nil:
		ts = fromFloat(num)
	case json.Unmarshal(rec.TS, &str) == nil:
		t, err := time.Parse(time.RFC3339Nano, str)
		if err != nil {
			return Conn{}, false
		}
		ts = t
	default:
		return Conn{}, false
	}
	c := Conn{Time: ts, Src: rec.Src, Dst: rec.Dst, Port: rec.Port, Proto: rec.Proto, Service: rec.Service,
		Duration: rec.Duration, BytesOut: rec.Out, BytesIn: rec.In, Host: rec.SNI}
	return c, valid(c)
}

// squid parses the native access.log format:
//
//	time elapsed client code/status bytes method URL user hierarchy/peer type
func squid(line string) (Conn, bool) {
	f := strings.Fields(line)
	if len(f) < 9 {
		return Conn{}, false
	}
	ts, err := epoch(f[0])
	if err != nil {
		return Conn{}, false
	}
	elapsed, _ := strconv.ParseFloat(f[1], 64)
	size, _ := strconv.ParseInt(f[4], 10, 64)
	host, port := target(f[5], f[6])
	if host == "" {
		return Conn{}, false
	}
	dst := host
	if _, peer, ok := strings.Cut(f[8], "/"); ok && peer != "-" && net.ParseIP(peer) != nil {
		dst = peer
	}
	c := Conn{Time: ts, Src: f[2], Dst: dst, Port: port, Proto: "tcp", Service: "http", Host: host,
		Duration: elapsed / 1000, BytesIn: size}
	return c, valid(c)
}

func target(method, raw string) (string, int) {
	if method == "CONNECT" {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return raw, 443
		}
		n, _ := strconv.Atoi(p)
		return h, n
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", 0
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 80
		if u.Scheme == "https" {
			port = 443
		}
	}
	return u.Hostname(), port
}

func epoch(s string) (time.Time, error) {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return time.Time{}, err
	}
	return fromFloat(f), nil
}

func fromFloat(f float64) time.Time {
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC()
}

func valid(c Conn) bool { return c.Src != "" && c.Dst != "" && !c.Time.IsZero() }
