// Package stats has the robust statistics beacon scoring relies on:
// quantiles, median absolute deviation and Bowley skewness. Robust
// measures matter here because a single missed check-in doubles one
// interval and would wreck a mean or standard deviation.
package stats

import (
	"math"
	"slices"
)

// Sorted returns a sorted copy of xs.
func Sorted(xs []float64) []float64 {
	s := slices.Clone(xs)
	slices.Sort(s)
	return s
}

// Quantile returns the q-th quantile (0..1) of sorted data using linear
// interpolation between closest ranks. It returns NaN for empty input.
func Quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	if q <= 0 {
		return sorted[0]
	}
	if q >= 1 {
		return sorted[len(sorted)-1]
	}
	pos := q * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	frac := pos - float64(lo)
	if lo+1 >= len(sorted) {
		return sorted[lo]
	}
	return sorted[lo] + frac*(sorted[lo+1]-sorted[lo])
}

// Median of unsorted data.
func Median(xs []float64) float64 {
	return Quantile(Sorted(xs), 0.5)
}

// MAD is the median absolute deviation from the median.
func MAD(xs []float64) float64 {
	if len(xs) == 0 {
		return math.NaN()
	}
	m := Median(xs)
	dev := make([]float64, len(xs))
	for i, x := range xs {
		dev[i] = math.Abs(x - m)
	}
	return Median(dev)
}

// Bowley returns the quartile skewness of sorted data, in [-1, 1].
// Symmetric data gives 0. When the quartiles coincide the spread is zero
// and the data is treated as perfectly symmetric.
func Bowley(sorted []float64) float64 {
	q1, q2, q3 := Quantile(sorted, 0.25), Quantile(sorted, 0.5), Quantile(sorted, 0.75)
	if q3-q1 == 0 {
		return 0
	}
	return (q3 + q1 - 2*q2) / (q3 - q1)
}

// Diffs returns the gaps between consecutive values.
func Diffs(xs []float64) []float64 {
	if len(xs) < 2 {
		return nil
	}
	out := make([]float64, len(xs)-1)
	for i := range out {
		out[i] = xs[i+1] - xs[i]
	}
	return out
}

// Clamp01 limits v to [0, 1], mapping NaN to 0.
func Clamp01(v float64) float64 {
	switch {
	case math.IsNaN(v), v < 0:
		return 0
	case v > 1:
		return 1
	}
	return v
}
