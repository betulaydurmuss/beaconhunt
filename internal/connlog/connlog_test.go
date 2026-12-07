package connlog

import (
	"strings"
	"testing"
	"time"
)

const zeekTSV = `#separator \x09
#set_separator	,
#path	conn
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state
#types	time	string	addr	port	addr	port	enum	string	interval	count	count	string
1764500000.250000	C1	10.20.1.23	50122	203.0.113.66	443	tcp	ssl	0.412	320	1210	SF
1764500060.100000	C2	10.20.1.23	50123	203.0.113.66	443	tcp	-	-	-	-	S0
bad	row
`

func TestZeekTSV(t *testing.T) {
	cs, st, err := NewReader().All(strings.NewReader(zeekTSV))
	if err != nil {
		t.Fatal(err)
	}
	if st.Matched != 2 || st.Skipped != 1 {
		t.Fatalf("stats %+v", st)
	}
	c := cs[0]
	want := time.Unix(1764500000, 250000000).UTC()
	if !c.Time.Equal(want) || c.Src != "10.20.1.23" || c.Dst != "203.0.113.66" || c.Port != 443 ||
		c.Service != "ssl" || c.BytesOut != 320 || c.BytesIn != 1210 || c.Duration != 0.412 {
		t.Fatalf("row 1: %+v", c)
	}
	if cs[1].Service != "" || cs[1].BytesOut != 0 {
		t.Fatalf("unset fields should be zero: %+v", cs[1])
	}
}

func TestHeaderlessTSVUsesDefaultLayout(t *testing.T) {
	c, ok := NewReader().Line("1764500000\tC1\t10.0.0.1\t1\t192.0.2.5\t53\tudp\tdns\t0.01\t40\t90\tSF")
	if !ok || c.Port != 53 || c.Service != "dns" {
		t.Fatalf("%+v %v", c, ok)
	}
}

func TestReorderedFields(t *testing.T) {
	r := NewReader()
	r.Line("#fields\tid.resp_h\tts\tid.orig_h\tid.resp_p\tserver_name")
	c, ok := r.Line("198.51.100.4\t1764500000\t10.0.0.9\t8443\tsync.example.net")
	if !ok || c.Dst != "198.51.100.4" || c.Src != "10.0.0.9" || c.Port != 8443 || c.Host != "sync.example.net" {
		t.Fatalf("%+v %v", c, ok)
	}
}

func TestZeekJSON(t *testing.T) {
	r := NewReader()
	c, ok := r.Line(`{"ts":1764500000.5,"id.orig_h":"10.0.0.2","id.resp_h":"203.0.113.9","id.resp_p":80,"proto":"tcp","orig_bytes":12,"resp_bytes":99}`)
	if !ok || c.Port != 80 || c.BytesIn != 99 || c.Time.Nanosecond() != 500000000 {
		t.Fatalf("numeric ts: %+v %v", c, ok)
	}
	c, ok = r.Line(`{"ts":"2026-11-30T10:00:00.000000Z","id.orig_h":"10.0.0.2","id.resp_h":"203.0.113.9","id.resp_p":443,"server_name":"c2.example.org"}`)
	if !ok || c.Host != "c2.example.org" || c.Time.Hour() != 10 {
		t.Fatalf("iso ts: %+v %v", c, ok)
	}
	if _, ok := r.Line(`{"ts":true}`); ok {
		t.Fatal("bad ts accepted")
	}
}

func TestSquid(t *testing.T) {
	r := NewReader()
	c, ok := r.Line("1764500000.123    512 10.20.1.17 TCP_TUNNEL/200 4312 CONNECT cdn.example.com:443 - HIER_DIRECT/203.0.113.66 -")
	if !ok || c.Host != "cdn.example.com" || c.Port != 443 || c.Dst != "203.0.113.66" || c.Duration != 0.512 || c.BytesIn != 4312 {
		t.Fatalf("connect: %+v %v", c, ok)
	}
	c, ok = r.Line("1764500001.000 20 10.20.1.17 TCP_MISS/200 880 GET http://telemetry.example.org/ping?id=1 - HIER_DIRECT/- text/plain")
	if !ok || c.Host != "telemetry.example.org" || c.Port != 80 || c.Dst != "telemetry.example.org" {
		t.Fatalf("get: %+v %v", c, ok)
	}
}

func TestKeyPrefersHost(t *testing.T) {
	a := Conn{Src: "10.0.0.1", Dst: "203.0.113.1", Port: 443, Host: "c2.example.org"}
	b := a
	b.Dst = "203.0.113.2"
	if a.Key() != b.Key() || a.Key() != "10.0.0.1>c2.example.org:443" {
		t.Fatalf("keys %s %s", a.Key(), b.Key())
	}
}
