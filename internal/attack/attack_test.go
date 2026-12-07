package attack

import (
	"slices"
	"testing"
)

func TestLookupAndURL(t *testing.T) {
	tech, ok := Lookup("T1071.004")
	if !ok || tech.Tactic != CommandAndControl {
		t.Fatalf("%+v %v", tech, ok)
	}
	if tech.URL() != "https://attack.mitre.org/techniques/T1071/004/" {
		t.Fatalf("url %s", tech.URL())
	}
	if _, ok := Lookup("T0000"); ok {
		t.Fatal("unknown id resolved")
	}
}

func TestTacticsCoverCatalog(t *testing.T) {
	for _, tech := range All() {
		if !slices.Contains(Tactics, tech.Tactic) {
			t.Errorf("%s has unlisted tactic %q", tech.ID, tech.Tactic)
		}
	}
}

func TestMustLookupPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	MustLookup("T0000")
}
