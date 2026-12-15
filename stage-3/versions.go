package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	EcoPlain = "plain"
	EcoWren  = "wren"
	EcoHeron = "heron"
	EcoCrane = "crane"
)

var (
	numReg       = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)
	wrenIdentReg = regexp.MustCompile(`^[0-9A-Za-z-]+$`)
	heronBodyReg = regexp.MustCompile(`^((?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,4})(?:(a|b|rc|\.post|\.dev)(0|[1-9][0-9]{0,8}))?$`)
)

func IsValidEcosystem(eco string) bool {
	switch eco {
	case EcoPlain, EcoWren, EcoHeron, EcoCrane:
		return true
	default:
		return false
	}
}

type wrenIdent struct {
	isNum bool
	num   int64
	str   string
}

type cranePair struct {
	nd  string
	num int64
}

// EcoVersion represents a validated version within one of the four ecosystems.
// Two versions in the same ecosystem are equivalent iff Compare(a, b) == 0,
// which holds iff a.Canonical == b.Canonical.
type EcoVersion struct {
	Ecosystem string
	Raw       string
	Canonical string

	// plain & wren
	major, minor, patch int64
	wrenPre             []wrenIdent

	// heron
	epoch      int64
	heronRel   [5]int64
	heronKind  int // 0=.dev, 1=a, 2=b, 3=rc, 4=none, 5=.post
	heronSufN  int64

	// crane (uses epoch too)
	craneUp  []cranePair
	craneRev []cranePair
}

func (v EcoVersion) String() string {
	return v.Raw
}

func ParseEcoVersion(eco, s string) (EcoVersion, bool) {
	if len(s) == 0 || len(s) > 64 {
		return EcoVersion{}, false
	}
	switch eco {
	case EcoPlain:
		return parsePlainVersion(s)
	case EcoWren:
		return parseWrenVersion(s)
	case EcoHeron:
		return parseHeronVersion(s)
	case EcoCrane:
		return parseCraneVersion(s)
	default:
		return EcoVersion{}, false
	}
}

func parsePlainVersion(s string) (EcoVersion, bool) {
	if !versionRegex.MatchString(s) {
		return EcoVersion{}, false
	}
	parts := strings.Split(s, ".")
	maj, e1 := strconv.ParseInt(parts[0], 10, 64)
	min, e2 := strconv.ParseInt(parts[1], 10, 64)
	pat, e3 := strconv.ParseInt(parts[2], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil {
		return EcoVersion{}, false
	}
	return EcoVersion{
		Ecosystem: EcoPlain,
		Raw:       s,
		Canonical: fmt.Sprintf("plain:%d.%d.%d", maj, min, pat),
		major:     maj,
		minor:     min,
		patch:     pat,
	}, true
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseWrenVersion(s string) (EcoVersion, bool) {
	beforePlus := s
	if plusIdx := strings.IndexByte(s, '+'); plusIdx >= 0 {
		beforePlus = s[:plusIdx]
		buildStr := s[plusIdx+1:]
		if buildStr == "" {
			return EcoVersion{}, false
		}
		for _, id := range strings.Split(buildStr, ".") {
			if id == "" || !wrenIdentReg.MatchString(id) {
				return EcoVersion{}, false
			}
		}
	}

	coreStr := beforePlus
	var preIdents []wrenIdent
	var canonPre []string
	if dashIdx := strings.IndexByte(beforePlus, '-'); dashIdx >= 0 {
		coreStr = beforePlus[:dashIdx]
		preStr := beforePlus[dashIdx+1:]
		if preStr == "" {
			return EcoVersion{}, false
		}
		parts := strings.Split(preStr, ".")
		preIdents = make([]wrenIdent, 0, len(parts))
		canonPre = make([]string, 0, len(parts))
		for _, id := range parts {
			if id == "" || !wrenIdentReg.MatchString(id) {
				return EcoVersion{}, false
			}
			if isAllDigits(id) {
				if !numReg.MatchString(id) {
					return EcoVersion{}, false
				}
				n, err := strconv.ParseInt(id, 10, 64)
				if err != nil {
					return EcoVersion{}, false
				}
				preIdents = append(preIdents, wrenIdent{isNum: true, num: n, str: id})
				canonPre = append(canonPre, id)
			} else {
				preIdents = append(preIdents, wrenIdent{isNum: false, str: id})
				canonPre = append(canonPre, id)
			}
		}
	}

	if !versionRegex.MatchString(coreStr) {
		return EcoVersion{}, false
	}
	cParts := strings.Split(coreStr, ".")
	maj, e1 := strconv.ParseInt(cParts[0], 10, 64)
	min, e2 := strconv.ParseInt(cParts[1], 10, 64)
	pat, e3 := strconv.ParseInt(cParts[2], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil {
		return EcoVersion{}, false
	}

	canon := fmt.Sprintf("wren:%d.%d.%d", maj, min, pat)
	if len(canonPre) > 0 {
		canon += "-" + strings.Join(canonPre, ".")
	}
	return EcoVersion{
		Ecosystem: EcoWren,
		Raw:       s,
		Canonical: canon,
		major:     maj,
		minor:     min,
		patch:     pat,
		wrenPre:   preIdents,
	}, true
}

func parseHeronVersion(s string) (EcoVersion, bool) {
	var epoch int64
	rest := s
	if bangIdx := strings.IndexByte(s, '!'); bangIdx >= 0 {
		epStr := s[:bangIdx]
		if !numReg.MatchString(epStr) {
			return EcoVersion{}, false
		}
		ep, err := strconv.ParseInt(epStr, 10, 64)
		if err != nil {
			return EcoVersion{}, false
		}
		epoch = ep
		rest = s[bangIdx+1:]
	}
	m := heronBodyReg.FindStringSubmatch(rest)
	if m == nil {
		return EcoVersion{}, false
	}
	var rel [5]int64
	relParts := strings.Split(m[1], ".")
	for i, rp := range relParts {
		n, err := strconv.ParseInt(rp, 10, 64)
		if err != nil {
			return EcoVersion{}, false
		}
		rel[i] = n
	}

	kind := 4 // none
	var sufN int64
	if m[2] != "" {
		switch m[2] {
		case ".dev":
			kind = 0
		case "a":
			kind = 1
		case "b":
			kind = 2
		case "rc":
			kind = 3
		case ".post":
			kind = 5
		default:
			return EcoVersion{}, false
		}
		n, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil {
			return EcoVersion{}, false
		}
		sufN = n
	}

	canon := fmt.Sprintf("heron:%d!%d.%d.%d.%d.%d:%d:%d",
		epoch, rel[0], rel[1], rel[2], rel[3], rel[4], kind, sufN)
	return EcoVersion{
		Ecosystem: EcoHeron,
		Raw:       s,
		Canonical: canon,
		epoch:     epoch,
		heronRel:  rel,
		heronKind: kind,
		heronSufN: sufN,
	}, true
}

func isCraneChar(c byte) bool {
	return (c >= '0' && c <= '9') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		c == '.' || c == '+' || c == '~'
}

func parseCranePart(s string, mustStartWithDigit bool) ([]cranePair, bool) {
	if len(s) == 0 {
		return nil, false
	}
	if mustStartWithDigit && (s[0] < '0' || s[0] > '9') {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		if !isCraneChar(s[i]) {
			return nil, false
		}
	}

	var pairs []cranePair
	i := 0
	for i < len(s) {
		ndStart := i
		for i < len(s) && (s[i] < '0' || s[i] > '9') {
			i++
		}
		nd := s[ndStart:i]

		dStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		var num int64
		if i > dStart {
			if i-dStart > 9 {
				return nil, false
			}
			n, err := strconv.ParseInt(s[dStart:i], 10, 64)
			if err != nil {
				return nil, false
			}
			num = n
		}
		pairs = append(pairs, cranePair{nd: nd, num: num})
	}

	// Normalize by stripping trailing empty-nondigit zero pairs so canonical key is bijective.
	for len(pairs) > 0 {
		last := pairs[len(pairs)-1]
		if last.nd == "" && last.num == 0 {
			pairs = pairs[:len(pairs)-1]
		} else {
			break
		}
	}
	return pairs, true
}

func encodeCranePairs(pairs []cranePair) string {
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(p.nd)
		b.WriteByte('/')
		b.WriteString(strconv.FormatInt(p.num, 10))
	}
	return b.String()
}

func parseCraneVersion(s string) (EcoVersion, bool) {
	var epoch int64
	rest := s
	if colonIdx := strings.IndexByte(s, ':'); colonIdx >= 0 {
		epStr := s[:colonIdx]
		if !numReg.MatchString(epStr) {
			return EcoVersion{}, false
		}
		ep, err := strconv.ParseInt(epStr, 10, 64)
		if err != nil {
			return EcoVersion{}, false
		}
		epoch = ep
		rest = s[colonIdx+1:]
	}

	upStr := rest
	revStr := "0"
	if dashIdx := strings.IndexByte(rest, '-'); dashIdx >= 0 {
		upStr = rest[:dashIdx]
		revStr = rest[dashIdx+1:]
		if revStr == "" {
			return EcoVersion{}, false
		}
	}

	upPairs, ok := parseCranePart(upStr, true)
	if !ok {
		return EcoVersion{}, false
	}
	revPairs, ok := parseCranePart(revStr, false)
	if !ok {
		return EcoVersion{}, false
	}

	canon := fmt.Sprintf("crane:%d:%s|%s", epoch, encodeCranePairs(upPairs), encodeCranePairs(revPairs))
	return EcoVersion{
		Ecosystem: EcoCrane,
		Raw:       s,
		Canonical: canon,
		epoch:     epoch,
		craneUp:   upPairs,
		craneRev:  revPairs,
	}, true
}

func cmpInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func craneCharRank(c byte) int {
	if c == '~' {
		return 0
	}
	// end-of-run has rank 1
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
		return int(c)
	}
	if c == '.' {
		return 200
	}
	if c == '+' {
		return 201
	}
	return 300
}

func compareCraneNonDigit(a, b string) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		ra := 1 // end-of-run
		if i < len(a) {
			ra = craneCharRank(a[i])
		}
		rb := 1 // end-of-run
		if i < len(b) {
			rb = craneCharRank(b[i])
		}
		if ra != rb {
			if ra < rb {
				return -1
			}
			return 1
		}
	}
	return 0
}

func compareCranePairs(a, b []cranePair) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var pa, pb cranePair
		if i < len(a) {
			pa = a[i]
		}
		if i < len(b) {
			pb = b[i]
		}
		if c := compareCraneNonDigit(pa.nd, pb.nd); c != 0 {
			return c
		}
		if c := cmpInt64(pa.num, pb.num); c != 0 {
			return c
		}
	}
	return 0
}

// Compare compares two versions within the same ecosystem.
func (v EcoVersion) Compare(o EcoVersion) int {
	switch v.Ecosystem {
	case EcoPlain:
		if c := cmpInt64(v.major, o.major); c != 0 {
			return c
		}
		if c := cmpInt64(v.minor, o.minor); c != 0 {
			return c
		}
		return cmpInt64(v.patch, o.patch)

	case EcoWren:
		if c := cmpInt64(v.major, o.major); c != 0 {
			return c
		}
		if c := cmpInt64(v.minor, o.minor); c != 0 {
			return c
		}
		if c := cmpInt64(v.patch, o.patch); c != 0 {
			return c
		}
		aHasPre := len(v.wrenPre) > 0
		bHasPre := len(o.wrenPre) > 0
		if !aHasPre && !bHasPre {
			return 0
		}
		if !aHasPre && bHasPre {
			return 1 // no pre-release > has pre-release
		}
		if aHasPre && !bHasPre {
			return -1
		}
		minLen := len(v.wrenPre)
		if len(o.wrenPre) < minLen {
			minLen = len(o.wrenPre)
		}
		for i := 0; i < minLen; i++ {
			a, b := v.wrenPre[i], o.wrenPre[i]
			switch {
			case a.isNum && b.isNum:
				if c := cmpInt64(a.num, b.num); c != 0 {
					return c
				}
			case !a.isNum && !b.isNum:
				if a.str < b.str {
					return -1
				}
				if a.str > b.str {
					return 1
				}
			case a.isNum && !b.isNum:
				// Spec: a numeric identifier is newer than an alphanumeric one.
				return 1
			default:
				return -1
			}
		}
		return cmpInt64(int64(len(v.wrenPre)), int64(len(o.wrenPre)))

	case EcoHeron:
		if c := cmpInt64(v.epoch, o.epoch); c != 0 {
			return c
		}
		for i := 0; i < 5; i++ {
			if c := cmpInt64(v.heronRel[i], o.heronRel[i]); c != 0 {
				return c
			}
		}
		if v.heronKind != o.heronKind {
			if v.heronKind < o.heronKind {
				return -1
			}
			return 1
		}
		return cmpInt64(v.heronSufN, o.heronSufN)

	case EcoCrane:
		if c := cmpInt64(v.epoch, o.epoch); c != 0 {
			return c
		}
		if c := compareCranePairs(v.craneUp, o.craneUp); c != 0 {
			return c
		}
		return compareCranePairs(v.craneRev, o.craneRev)

	default:
		return strings.Compare(v.Raw, o.Raw)
	}
}
