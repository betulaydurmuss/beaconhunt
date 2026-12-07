// Package attack holds the MITRE ATT&CK techniques that periodic
// outbound traffic can give evidence for.
package attack

import "strings"

// Tactic names.
const (
	CommandAndControl = "Command and Control"
	Exfiltration      = "Exfiltration"
)

// Tactics lists every tactic the catalog uses, in matrix order.
var Tactics = []string{CommandAndControl, Exfiltration}

// Technique is one ATT&CK technique or sub-technique.
type Technique struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
}

// URL links to the technique page on attack.mitre.org.
func (t Technique) URL() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(t.ID, ".", "/") + "/"
}

var catalog = []Technique{
	{"T1071", "Application Layer Protocol", CommandAndControl},
	{"T1071.001", "Application Layer Protocol: Web Protocols", CommandAndControl},
	{"T1071.004", "Application Layer Protocol: DNS", CommandAndControl},
	{"T1573", "Encrypted Channel", CommandAndControl},
	{"T1571", "Non-Standard Port", CommandAndControl},
	{"T1029", "Scheduled Transfer", Exfiltration},
	{"T1041", "Exfiltration Over C2 Channel", Exfiltration},
}

// All returns the catalog in matrix order.
func All() []Technique {
	out := make([]Technique, len(catalog))
	copy(out, catalog)
	return out
}

// Lookup returns the technique with the given ID.
func Lookup(id string) (Technique, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// MustLookup is Lookup for IDs known at compile time.
func MustLookup(id string) Technique {
	t, ok := Lookup(id)
	if !ok {
		panic("attack: unknown technique " + id)
	}
	return t
}
