package allow

import (
	"strings"
	"testing"
)

func TestParseAndMatch(t *testing.T) {
	l, err := Parse(strings.NewReader(`
# expected periodic traffic
192.0.2.0/28
198.51.100.10        # update mirror
*.updates.example.com
port:123
`))
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != 4 {
		t.Fatalf("len = %d", l.Len())
	}
	for _, c := range []struct {
		dst, host string
		port      int
		want      bool
	}{
		{"192.0.2.5", "", 443, true},
		{"192.0.2.77", "", 443, false},
		{"198.51.100.10", "", 80, true},
		{"203.0.113.1", "cdn.updates.example.com", 443, true},
		{"203.0.113.1", "updates.example.com", 443, true},
		{"203.0.113.1", "notupdates.example.com", 443, false},
		{"203.0.113.1", "", 123, true},
		{"::ffff:192.0.2.1", "", 80, true},
	} {
		if got := l.Match(c.dst, c.host, c.port); got != c.want {
			t.Errorf("Match(%s, %s, %d) = %v", c.dst, c.host, c.port, got)
		}
	}
}

func TestRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"port:0", "port:x", "not a host", "localhost"} {
		if _, err := Parse(strings.NewReader(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNilList(t *testing.T) {
	var l *List
	if l.Match("192.0.2.1", "", 1) || l.Len() != 0 {
		t.Fatal("nil list must match nothing")
	}
}
