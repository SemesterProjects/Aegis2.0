package collector

import "math"

func ShannonEntropy(sample []byte) float64 {
	if len(sample) == 0 {
		return 0
	}
	counts := [256]uint64{}
	for _, value := range sample {
		counts[value]++
	}
	total := float64(len(sample))
	entropy := 0.0
	for _, count := range counts {
		if count == 0 {
			continue
		}
		probability := float64(count) / total
		entropy -= probability * math.Log2(probability)
	}
	return entropy
}
