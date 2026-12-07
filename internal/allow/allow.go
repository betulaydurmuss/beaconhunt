// Package allow matches destinations that are expected to be periodic,
// such as time servers and update checks, so they can be set aside.
package allow

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// List holds address prefixes and host name suffixes.
type List struct {
	prefixes []netip.Prefix
	suffixes []string
	ports    map[int]bool
}

// Parse reads one entry per line. An entry is a CIDR or address
// ("192.0.2.0/24", "198.51.100.10"), a host name that also matches its
// subdomains ("updates.example.com"), or a port ("port:123"). Blank lines
// and text after # are ignored.
func Parse(r io.Reader) (*List, error) {
	l := &List{ports: map[int]bool{}}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" {
			continue
		}
		if err := l.Add(line); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	return l, sc.Err()
}

// Add appends one entry.
func (l *List) Add(entry string) error {
	if l.ports == nil {
		l.ports = map[int]bool{}
	}
	if p, ok := strings.CutPrefix(entry, "port:"); ok {
		var port int
		if _, err := fmt.Sscanf(p, "%d", &port); err != nil || port <= 0 || port > 65535 {
			return fmt.Errorf("bad port %q", p)
		}
		l.ports[port] = true
		return nil
	}
	if pfx, err := netip.ParsePrefix(entry); err == nil {
		l.prefixes = append(l.prefixes, pfx.Masked())
		return nil
	}
	if a, err := netip.ParseAddr(entry); err == nil {
		l.prefixes = append(l.prefixes, netip.PrefixFrom(a, a.BitLen()))
		return nil
	}
	if strings.ContainsAny(entry, " /:") || !strings.Contains(entry, ".") {
		return fmt.Errorf("not an address, prefix, host or port: %q", entry)
	}
	l.suffixes = append(l.suffixes, strings.TrimPrefix(entry, "*."))
	return nil
}

// Match reports whether a destination is allowed. host may be empty.
func (l *List) Match(dst, host string, port int) bool {
	if l == nil {
		return false
	}
	if l.ports[port] {
		return true
	}
	if a, err := netip.ParseAddr(dst); err == nil {
		for _, p := range l.prefixes {
			if p.Contains(a.Unmap()) {
				return true
			}
		}
	}
	for _, name := range []string{strings.ToLower(host), strings.ToLower(dst)} {
		if name == "" {
			continue
		}
		for _, s := range l.suffixes {
			if name == s || strings.HasSuffix(name, "."+s) {
				return true
			}
		}
	}
	return false
}

// Len is the number of entries.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.prefixes) + len(l.suffixes) + len(l.ports)
}
