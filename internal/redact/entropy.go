package redact

import "math"

// shannonEntropy returns the Shannon entropy of s in bits per byte.
// It operates on bytes rather than runes on purpose: the values this
// package judges are credentials, which are overwhelmingly ASCII, and
// a byte-wise measure is the one every published secret-scanning
// threshold is expressed against.
//
// An empty string has zero entropy.
func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}

	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}

	total := float64(len(s))
	var h float64
	for _, n := range counts {
		if n == 0 {
			continue
		}
		p := float64(n) / total
		h -= p * math.Log2(p)
	}
	return h
}
