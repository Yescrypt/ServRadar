package assess

// CVSS vectors as OSV gives them. The 3.x base score follows the formula of the
// specification; for 4.0 we only read how the attack is delivered.

import (
	"math"
	"slices"
	"strings"
)

// maxVectorLength leaves room for a 4.0 vector with every optional metric.
const maxVectorLength = 500

type vector struct {
	version string            // "3.0", "3.1" or "4.0"
	metrics map[string]string // only the metrics we use
}

// The eight base metrics of 3.x and their allowed values.
var cvss3Base = map[string][]string{
	"AV": {"N", "A", "L", "P"},
	"AC": {"L", "H"},
	"PR": {"N", "L", "H"},
	"UI": {"N", "R"},
	"S":  {"U", "C"},
	"C":  {"H", "L", "N"},
	"I":  {"H", "L", "N"},
	"A":  {"H", "L", "N"},
}

var cvss4Used = map[string][]string{
	"AV": {"N", "A", "L", "P"},
	"PR": {"N", "L", "H"},
	"UI": {"N", "P", "A"},
}

// Temporal and environmental metrics of 3.x: allowed, but not part of the base score.
var cvss3Ignored = []string{"E", "RL", "RC", "CR", "IR", "AR",
	"MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}

// parseCVSS reads a "CVSS:3.0/", "CVSS:3.1/" or "CVSS:4.0/" vector.
func parseCVSS(text string) (vector, bool) {
	if len(text) > maxVectorLength {
		return vector{}, false
	}
	fields := strings.Split(text, "/")
	switch fields[0] {
	case "CVSS:3.0", "CVSS:3.1":
		return parseMetrics(fields, cvss3Base, cvss3Ignored)
	case "CVSS:4.0":
		return parseMetrics(fields, cvss4Used, nil)
	}
	return vector{}, false
}

// parseMetrics wants every metric of "used" exactly once. A nil "ignored" means
// that any other KEY:VALUE is accepted.
func parseMetrics(fields []string, used map[string][]string, ignored []string) (vector, bool) {
	v := vector{version: strings.TrimPrefix(fields[0], "CVSS:"), metrics: map[string]string{}}
	for _, field := range fields[1:] {
		key, value, found := strings.Cut(field, ":")
		if !found || key == "" || value == "" || strings.Contains(value, ":") {
			return vector{}, false
		}
		allowed, isUsed := used[key]
		if !isUsed {
			if ignored != nil && !slices.Contains(ignored, key) {
				return vector{}, false
			}
			continue
		}
		if _, twice := v.metrics[key]; twice || !slices.Contains(allowed, value) {
			return vector{}, false
		}
		v.metrics[key] = value
	}
	return v, len(v.metrics) == len(used)
}

// remote reports an attack over the network that needs no login and no user.
func (v vector) remote() bool {
	return v.metrics["AV"] == "N" && v.metrics["PR"] == "N" && v.metrics["UI"] == "N"
}

// score is the base score. 4.0 has a different, table based method that we do
// not implement, so it returns false.
func (v vector) score() (float64, bool) {
	if v.version != "3.0" && v.version != "3.1" {
		return 0, false
	}
	impact := v.impact()
	if impact <= 0 {
		return 0, true
	}
	total := impact + v.exploitability()
	if v.metrics["S"] == "C" {
		total *= 1.08
	}
	total = math.Min(total, 10)
	if v.version == "3.0" {
		return roundUp30(total), true
	}
	return roundUp31(total), true
}

func (v vector) impact() float64 {
	weight := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	m := v.metrics
	iss := 1 - (1-weight[m["C"]])*(1-weight[m["I"]])*(1-weight[m["A"]])
	if m["S"] == "U" {
		return 6.42 * iss
	}
	// The other formula in 3.1 (0.9731, power of 13) is only for environmental scores.
	return 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
}

func (v vector) exploitability() float64 {
	m := v.metrics
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	// Privileges are worth more when the attack leaves its own component.
	if m["S"] == "C" {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	return 8.22 * av * ac * pr[m["PR"]] * ui
}

// roundUp31 is the integer Roundup of appendix A of the 3.1 specification.
func roundUp31(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

// roundUp30 rounds up to one decimal. The small subtraction stops a value such
// as 4.000000000001, a floating point leftover, from becoming 4.1.
func roundUp30(x float64) float64 {
	return math.Ceil(x*10-1e-9) / 10
}
