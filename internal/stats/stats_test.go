package stats

import (
	"math"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestQuantile(t *testing.T) {
	s := []float64{1, 2, 3, 4, 5}
	for _, c := range []struct{ q, want float64 }{{0, 1}, {0.25, 2}, {0.5, 3}, {0.75, 4}, {1, 5}, {0.1, 1.4}} {
		if got := Quantile(s, c.q); !near(got, c.want) {
			t.Errorf("Quantile(%v) = %v, want %v", c.q, got, c.want)
		}
	}
	if !math.IsNaN(Quantile(nil, 0.5)) {
		t.Error("empty input must give NaN")
	}
	if Quantile([]float64{7}, 0.5) != 7 {
		t.Error("single value")
	}
}

func TestMedianAndMAD(t *testing.T) {
	xs := []float64{60, 61, 59, 60, 120, 60, 58}
	if Median(xs) != 60 {
		t.Fatalf("median = %v", Median(xs))
	}
	if MAD(xs) != 1 {
		t.Fatalf("mad = %v, one outlier must not move it", MAD(xs))
	}
	if !math.IsNaN(MAD(nil)) {
		t.Fatal("empty mad")
	}
}

func TestBowley(t *testing.T) {
	if b := Bowley([]float64{1, 2, 3, 4, 5}); b != 0 {
		t.Fatalf("symmetric = %v", b)
	}
	if b := Bowley(Sorted([]float64{1, 1, 1, 2, 10, 30, 40})); b <= 0 {
		t.Fatalf("right skew should be positive, got %v", b)
	}
	if b := Bowley([]float64{5, 5, 5, 5}); b != 0 {
		t.Fatalf("constant data = %v", b)
	}
}

func TestDiffsAndClamp(t *testing.T) {
	d := Diffs([]float64{0, 60, 125})
	if len(d) != 2 || d[0] != 60 || d[1] != 65 {
		t.Fatalf("diffs = %v", d)
	}
	if Diffs([]float64{1}) != nil {
		t.Fatal("one value has no gaps")
	}
	if Clamp01(-1) != 0 || Clamp01(2) != 1 || Clamp01(math.NaN()) != 0 || Clamp01(0.4) != 0.4 {
		t.Fatal("clamp")
	}
}

func TestSortedDoesNotMutate(t *testing.T) {
	xs := []float64{3, 1, 2}
	_ = Sorted(xs)
	if xs[0] != 3 {
		t.Fatal("input mutated")
	}
}
