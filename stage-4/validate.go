package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	packageRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	idRegex      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	versionRegex = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	strictIntReg = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)
	nonNegIntReg = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	posIntReg    = regexp.MustCompile(`^[1-9][0-9]*$`)
)

type jKind int

const (
	jNull jKind = iota
	jBool
	jNumber
	jString
	jArray
	jObject
)

type jval struct {
	kind jKind
	b    bool
	num  string
	str  string
	arr  []*jval
	obj  map[string]*jval
}

const maxJSONDepth = 64

func parseStrictJSON(raw []byte) (*jval, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid utf-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := parseJVal(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func parseJVal(dec *json.Decoder, depth int) (*jval, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case nil:
		return &jval{kind: jNull}, nil
	case bool:
		return &jval{kind: jBool, b: t}, nil
	case json.Number:
		return &jval{kind: jNumber, num: string(t)}, nil
	case string:
		return &jval{kind: jString, str: t}, nil
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]*jval)
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errors.New("expected object key string")
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("duplicate key %q", key)
				}
				val, err := parseJVal(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errors.New("expected '}'")
			}
			return &jval{kind: jObject, obj: obj}, nil
		case '[':
			arr := make([]*jval, 0)
			for dec.More() {
				elem, err := parseJVal(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, elem)
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errors.New("expected ']'")
			}
			return &jval{kind: jArray, arr: arr}, nil
		default:
			return nil, fmt.Errorf("unexpected delimiter %q", t)
		}
	default:
		return nil, errors.New("unexpected JSON token")
	}
}

func (v *jval) canonical() string {
	var buf bytes.Buffer
	v.writeCanonical(&buf)
	return buf.String()
}

func (v *jval) writeCanonical(buf *bytes.Buffer) {
	switch v.kind {
	case jNull:
		buf.WriteString("null")
	case jBool:
		if v.b {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case jNumber:
		buf.WriteString(v.num)
	case jString:
		b, _ := json.Marshal(v.str)
		buf.Write(b)
	case jArray:
		buf.WriteByte('[')
		for i, e := range v.arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			e.writeCanonical(buf)
		}
		buf.WriteByte(']')
	case jObject:
		buf.WriteByte('{')
		keys := make([]string, 0, len(v.obj))
		for k := range v.obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			v.obj[k].writeCanonical(buf)
		}
		buf.WriteByte('}')
	}
}

func requireObject(v *jval, allowed map[string]bool) (map[string]*jval, error) {
	if v == nil || v.kind != jObject {
		return nil, errors.New("expected JSON object")
	}
	for k := range v.obj {
		if !allowed[k] {
			return nil, fmt.Errorf("unknown field %q", k)
		}
	}
	return v.obj, nil
}

func requireString(obj map[string]*jval, key string) (string, error) {
	v, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("missing field %q", key)
	}
	if v.kind != jString {
		return "", fmt.Errorf("field %q must be a string", key)
	}
	return v.str, nil
}

func optionalEcosystem(obj map[string]*jval, allowEcosystem bool) (string, error) {
	v, ok := obj["ecosystem"]
	if !ok {
		return EcoPlain, nil
	}
	if !allowEcosystem {
		return "", errors.New("ecosystem field not allowed in stage 1 payload")
	}
	if v.kind != jString || !IsValidEcosystem(v.str) {
		return "", errors.New("invalid ecosystem")
	}
	return v.str, nil
}

func requireEcosystem(obj map[string]*jval) (string, error) {
	s, err := requireString(obj, "ecosystem")
	if err != nil {
		return "", err
	}
	if !IsValidEcosystem(s) {
		return "", errors.New("invalid ecosystem")
	}
	return s, nil
}

func requireNonEmptyToken(obj map[string]*jval, key string) (string, error) {
	s, err := requireString(obj, key)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(s) == "" || strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("field %q must be a non-empty token", key)
	}
	return s, nil
}

func requireID(obj map[string]*jval, key string) (string, error) {
	s, err := requireString(obj, key)
	if err != nil {
		return "", err
	}
	if !idRegex.MatchString(s) {
		return "", fmt.Errorf("invalid id for %q", key)
	}
	return s, nil
}

func requirePackageName(obj map[string]*jval, key string) (string, error) {
	s, err := requireString(obj, key)
	if err != nil {
		return "", err
	}
	if !packageRegex.MatchString(s) {
		return "", fmt.Errorf("invalid package name for %q", key)
	}
	return s, nil
}

func requireEcoVersion(obj map[string]*jval, key, eco string) (EcoVersion, error) {
	s, err := requireString(obj, key)
	if err != nil {
		return EcoVersion{}, err
	}
	ver, ok := ParseEcoVersion(eco, s)
	if !ok {
		return EcoVersion{}, fmt.Errorf("invalid %s version for %q", eco, key)
	}
	return ver, nil
}

func parseStrictInt64(v *jval, field string) (int64, error) {
	if v == nil || v.kind != jNumber {
		return 0, fmt.Errorf("field %q must be an integer", field)
	}
	if !strictIntReg.MatchString(v.num) {
		return 0, fmt.Errorf("field %q must be an integer", field)
	}
	n, err := strconv.ParseInt(v.num, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("field %q integer out of range", field)
	}
	return n, nil
}

func requireDay(obj map[string]*jval, key string) (Day, error) {
	v, ok := obj[key]
	if !ok {
		return Day{}, fmt.Errorf("missing field %q", key)
	}
	if v == nil || v.kind != jNumber {
		return Day{}, fmt.Errorf("field %q must be an integer", key)
	}
	return ParseDayString(v.num)
}

func requireInt64(obj map[string]*jval, key string, min, max int64, hasMax bool) (int64, error) {
	v, ok := obj[key]
	if !ok {
		return 0, fmt.Errorf("missing field %q", key)
	}
	n, err := parseStrictInt64(v, key)
	if err != nil {
		return 0, err
	}
	if n < min || (hasMax && n > max) {
		return 0, fmt.Errorf("field %q out of range", key)
	}
	return n, nil
}

func requireArray(obj map[string]*jval, key string) ([]*jval, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing field %q", key)
	}
	if v.kind != jArray {
		return nil, fmt.Errorf("field %q must be an array", key)
	}
	return v.arr, nil
}

func parseWindows(v *jval) ([]int, error) {
	if v == nil || v.kind != jArray {
		return nil, errors.New("windows must be an array")
	}
	if len(v.arr) == 0 {
		return nil, errors.New("windows must be non-empty")
	}
	seen := make(map[int]bool, len(v.arr))
	res := make([]int, 0, len(v.arr))
	for _, elem := range v.arr {
		n, err := parseStrictInt64(elem, "windows")
		if err != nil || n < 0 || n > 6 {
			return nil, errors.New("windows entries must be integers 0..6")
		}
		w := int(n)
		if seen[w] {
			return nil, errors.New("windows entries must be distinct")
		}
		seen[w] = true
		res = append(res, w)
	}
	return res, nil
}

func parseEcoRange(v *jval, eco string) (Range, error) {
	obj, err := requireObject(v, map[string]bool{"introduced": true, "fixed": true})
	if err != nil {
		return Range{}, err
	}
	iv, okI := obj["introduced"]
	fv, okF := obj["fixed"]
	if !okI || !okF {
		return Range{}, errors.New("range must contain introduced and fixed")
	}
	var r Range
	if iv.kind == jNull {
		r.Introduced = nil
	} else if iv.kind == jString {
		ver, ok := ParseEcoVersion(eco, iv.str)
		if !ok {
			return Range{}, errors.New("invalid introduced version")
		}
		s := iv.str
		r.Introduced = &s
		r.introVer = &ver
	} else {
		return Range{}, errors.New("introduced must be version string or null")
	}

	if fv.kind == jNull {
		r.Fixed = nil
	} else if fv.kind == jString {
		ver, ok := ParseEcoVersion(eco, fv.str)
		if !ok {
			return Range{}, errors.New("invalid fixed version")
		}
		s := fv.str
		r.Fixed = &s
		r.fixedVer = &ver
	} else {
		return Range{}, errors.New("fixed must be version string or null")
	}

	if r.introVer != nil && r.fixedVer != nil {
		if r.introVer.Compare(*r.fixedVer) >= 0 {
			return Range{}, errors.New("introduced must be older than fixed")
		}
	}
	return r, nil
}

func validateIdempotencyHeader(vals []string) (string, error) {
	if len(vals) != 1 {
		return "", errors.New("Idempotency-Key header required exactly once")
	}
	key := vals[0]
	if !utf8.ValidString(key) {
		return "", errors.New("Idempotency-Key must be valid UTF-8")
	}
	if strings.TrimSpace(key) == "" {
		return "", errors.New("Idempotency-Key must be non-empty")
	}
	n := utf8.RuneCountInString(key)
	if n < 1 || n > 200 {
		return "", errors.New("Idempotency-Key must be 1 to 200 characters")
	}
	return key, nil
}

// Parsed request structs

type TokenRequest struct {
	Role   string // "feed" or "scanner", or ""
	TeamID string // team id, or ""
	Token  string
	Day    Day
}

func parseTokenRequest(v *jval) (TokenRequest, error) {
	obj, err := requireObject(v, map[string]bool{
		"role":    true,
		"team_id": true,
		"token":   true,
		"day":     true,
	})
	if err != nil {
		return TokenRequest{}, err
	}
	tok, err := requireNonEmptyToken(obj, "token")
	if err != nil {
		return TokenRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return TokenRequest{}, err
	}
	_, hasRole := obj["role"]
	_, hasTeam := obj["team_id"]
	if hasRole == hasTeam {
		return TokenRequest{}, errors.New("exactly one of role or team_id is required")
	}
	req := TokenRequest{Token: tok, Day: day}
	if hasRole {
		role, err := requireString(obj, "role")
		if err != nil {
			return TokenRequest{}, err
		}
		if role != "feed" && role != "scanner" {
			return TokenRequest{}, errors.New("role must be feed or scanner")
		}
		req.Role = role
	} else {
		tid, err := requireID(obj, "team_id")
		if err != nil {
			return TokenRequest{}, err
		}
		req.TeamID = tid
	}
	return req, nil
}

type ReleaseRequest struct {
	Ecosystem string
	Package   string
	Version   EcoVersion
	Day       Day
	Requires  []ReleaseRequirement
}

func parseReleaseRequirements(v *jval, eco, selfPkg string) ([]ReleaseRequirement, error) {
	if v == nil || v.kind != jArray {
		return nil, errors.New("requires must be an array")
	}
	if len(v.arr) > 10 {
		return nil, errors.New("requires must have at most 10 items")
	}
	seen := make(map[string]bool, len(v.arr))
	reqs := make([]ReleaseRequirement, 0, len(v.arr))
	for _, item := range v.arr {
		obj, err := requireObject(item, map[string]bool{"package": true, "range": true})
		if err != nil {
			return nil, err
		}
		reqPkg, err := requirePackageName(obj, "package")
		if err != nil {
			return nil, err
		}
		if reqPkg == selfPkg {
			return nil, errors.New("release cannot require its own package")
		}
		if seen[reqPkg] {
			return nil, fmt.Errorf("duplicate required package %q", reqPkg)
		}
		seen[reqPkg] = true
		rng, err := parseEcoRange(obj["range"], eco)
		if err != nil {
			return nil, err
		}
		reqs = append(reqs, ReleaseRequirement{Package: reqPkg, Range: rng})
	}
	return reqs, nil
}

func parseReleaseRequest(v *jval, allowEcosystem bool, allowRequires bool) (ReleaseRequest, error) {
	allowed := map[string]bool{
		"package": true,
		"version": true,
		"day":     true,
	}
	if allowEcosystem {
		allowed["ecosystem"] = true
	}
	if allowRequires {
		allowed["requires"] = true
	}
	obj, err := requireObject(v, allowed)
	if err != nil {
		return ReleaseRequest{}, err
	}
	eco, err := optionalEcosystem(obj, allowEcosystem)
	if err != nil {
		return ReleaseRequest{}, err
	}
	pkg, err := requirePackageName(obj, "package")
	if err != nil {
		return ReleaseRequest{}, err
	}
	ver, err := requireEcoVersion(obj, "version", eco)
	if err != nil {
		return ReleaseRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return ReleaseRequest{}, err
	}
	reqs := make([]ReleaseRequirement, 0)
	if rawReqs, hasReqs := obj["requires"]; hasReqs {
		reqs, err = parseReleaseRequirements(rawReqs, eco, pkg)
		if err != nil {
			return ReleaseRequest{}, err
		}
	}
	return ReleaseRequest{Ecosystem: eco, Package: pkg, Version: ver, Day: day, Requires: reqs}, nil
}

type YankRequest struct {
	Ecosystem string
	Package   string
	Version   EcoVersion
	Day       Day
}

func parseYankRequest(v *jval) (YankRequest, error) {
	obj, err := requireObject(v, map[string]bool{
		"ecosystem": true,
		"package":   true,
		"version":   true,
		"day":       true,
	})
	if err != nil {
		return YankRequest{}, err
	}
	eco, err := optionalEcosystem(obj, true)
	if err != nil {
		return YankRequest{}, err
	}
	pkg, err := requirePackageName(obj, "package")
	if err != nil {
		return YankRequest{}, err
	}
	ver, err := requireEcoVersion(obj, "version", eco)
	if err != nil {
		return YankRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return YankRequest{}, err
	}
	return YankRequest{Ecosystem: eco, Package: pkg, Version: ver, Day: day}, nil
}

type FreezeRequest struct {
	DeploymentID string
	From         Day
	Until        Day
	Day          Day
}

func parseFreezeRequest(v *jval) (FreezeRequest, error) {
	obj, err := requireObject(v, map[string]bool{
		"deployment_id": true,
		"from":          true,
		"until":         true,
		"day":           true,
	})
	if err != nil {
		return FreezeRequest{}, err
	}
	depID, err := requireID(obj, "deployment_id")
	if err != nil {
		return FreezeRequest{}, err
	}
	from, err := requireDay(obj, "from")
	if err != nil {
		return FreezeRequest{}, err
	}
	until, err := requireDay(obj, "until")
	if err != nil {
		return FreezeRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return FreezeRequest{}, err
	}
	if from.Cmp(day) < 0 {
		return FreezeRequest{}, errors.New("from must be at least day")
	}
	if until.Cmp(from) < 0 {
		return FreezeRequest{}, errors.New("until must be at least from")
	}
	return FreezeRequest{DeploymentID: depID, From: from, Until: until, Day: day}, nil
}

type AdvisoryRequest struct {
	AdvisoryID string
	Ecosystem  string
	Package    string
	Ranges     []Range
	Severity   int
	Likelihood int
	Day        Day
}

func parseAdvisoryRequest(v *jval, allowEcosystem bool) (AdvisoryRequest, error) {
	allowed := map[string]bool{
		"advisory_id": true,
		"package":     true,
		"ranges":      true,
		"severity":    true,
		"likelihood":  true,
		"day":         true,
	}
	if allowEcosystem {
		allowed["ecosystem"] = true
	}
	obj, err := requireObject(v, allowed)
	if err != nil {
		return AdvisoryRequest{}, err
	}
	advID, err := requireID(obj, "advisory_id")
	if err != nil {
		return AdvisoryRequest{}, err
	}
	eco, err := optionalEcosystem(obj, allowEcosystem)
	if err != nil {
		return AdvisoryRequest{}, err
	}
	pkg, err := requirePackageName(obj, "package")
	if err != nil {
		return AdvisoryRequest{}, err
	}
	rawRanges, err := requireArray(obj, "ranges")
	if err != nil {
		return AdvisoryRequest{}, err
	}
	if len(rawRanges) < 1 || len(rawRanges) > 10 {
		return AdvisoryRequest{}, errors.New("ranges must have 1 to 10 items")
	}
	ranges := make([]Range, 0, len(rawRanges))
	for _, rr := range rawRanges {
		r, err := parseEcoRange(rr, eco)
		if err != nil {
			return AdvisoryRequest{}, err
		}
		ranges = append(ranges, r)
	}
	sev, err := requireInt64(obj, "severity", 0, 100, true)
	if err != nil {
		return AdvisoryRequest{}, err
	}
	lik, err := requireInt64(obj, "likelihood", 0, 1000, true)
	if err != nil {
		return AdvisoryRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return AdvisoryRequest{}, err
	}
	return AdvisoryRequest{
		AdvisoryID: advID,
		Ecosystem:  eco,
		Package:    pkg,
		Ranges:     ranges,
		Severity:   int(sev),
		Likelihood: int(lik),
		Day:        day,
	}, nil
}

type ExploitedRequest struct {
	Day   Day
	Since *Day
}

func parseExploitedRequest(v *jval, allowSince bool) (ExploitedRequest, error) {
	allowed := map[string]bool{"day": true}
	if allowSince {
		allowed["since"] = true
	}
	obj, err := requireObject(v, allowed)
	if err != nil {
		return ExploitedRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return ExploitedRequest{}, err
	}
	var sincePtr *Day
	if _, hasSince := obj["since"]; hasSince {
		sd, err := requireDay(obj, "since")
		if err != nil {
			return ExploitedRequest{}, err
		}
		if sd.Cmp(day) > 0 {
			return ExploitedRequest{}, errors.New("since must be at most day")
		}
		sincePtr = sd.Ptr()
	}
	return ExploitedRequest{Day: day, Since: sincePtr}, nil
}

type AmendmentRequest struct {
	Day      Day
	Ranges   []Range
	Severity *int
}

func parseAmendmentRequest(v *jval, eco string) (AmendmentRequest, error) {
	obj, err := requireObject(v, map[string]bool{
		"day":      true,
		"ranges":   true,
		"severity": true,
	})
	if err != nil {
		return AmendmentRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return AmendmentRequest{}, err
	}
	_, hasRanges := obj["ranges"]
	_, hasSev := obj["severity"]
	if !hasRanges && !hasSev {
		return AmendmentRequest{}, errors.New("at least one of ranges or severity is required")
	}
	var ranges []Range
	if hasRanges {
		rawRanges, err := requireArray(obj, "ranges")
		if err != nil {
			return AmendmentRequest{}, err
		}
		if len(rawRanges) < 1 || len(rawRanges) > 10 {
			return AmendmentRequest{}, errors.New("ranges must have 1 to 10 items")
		}
		ranges = make([]Range, 0, len(rawRanges))
		for _, rr := range rawRanges {
			r, err := parseEcoRange(rr, eco)
			if err != nil {
				return AmendmentRequest{}, err
			}
			ranges = append(ranges, r)
		}
	}
	var sevPtr *int
	if hasSev {
		sev, err := requireInt64(obj, "severity", 0, 100, true)
		if err != nil {
			return AmendmentRequest{}, err
		}
		sv := int(sev)
		sevPtr = &sv
	}
	return AmendmentRequest{
		Day:      day,
		Ranges:   ranges,
		Severity: sevPtr,
	}, nil
}

type WithdrawalRequest struct {
	Day Day
}

func parseWithdrawalRequest(v *jval) (WithdrawalRequest, error) {
	obj, err := requireObject(v, map[string]bool{"day": true})
	if err != nil {
		return WithdrawalRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return WithdrawalRequest{}, err
	}
	return WithdrawalRequest{Day: day}, nil
}

type AcceptanceRequest struct {
	DeploymentID string
	AdvisoryID   string
	Until        Day
	Day          Day
}

func parseAcceptanceRequest(v *jval) (AcceptanceRequest, error) {
	obj, err := requireObject(v, map[string]bool{
		"deployment_id": true,
		"advisory_id":   true,
		"until":         true,
		"day":           true,
	})
	if err != nil {
		return AcceptanceRequest{}, err
	}
	depID, err := requireID(obj, "deployment_id")
	if err != nil {
		return AcceptanceRequest{}, err
	}
	advID, err := requireID(obj, "advisory_id")
	if err != nil {
		return AcceptanceRequest{}, err
	}
	until, err := requireDay(obj, "until")
	if err != nil {
		return AcceptanceRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return AcceptanceRequest{}, err
	}
	if until.Cmp(day) < 0 {
		return AcceptanceRequest{}, errors.New("until must be at least day")
	}
	return AcceptanceRequest{
		DeploymentID: depID,
		AdvisoryID:   advID,
		Until:        until,
		Day:          day,
	}, nil
}

type ScanPackage struct {
	Ecosystem string
	Package   string
	Version   EcoVersion
}

type ScanRequest struct {
	Day      Day
	Packages []ScanPackage
}

func parseScanRequest(v *jval, allowEcosystem bool) (ScanRequest, error) {
	obj, err := requireObject(v, map[string]bool{
		"day":      true,
		"packages": true,
	})
	if err != nil {
		return ScanRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return ScanRequest{}, err
	}
	rawPkgs, err := requireArray(obj, "packages")
	if err != nil {
		return ScanRequest{}, err
	}
	pkgAllowed := map[string]bool{"package": true, "version": true}
	if allowEcosystem {
		pkgAllowed["ecosystem"] = true
	}
	seen := make(map[PkgKey]bool, len(rawPkgs))
	pkgs := make([]ScanPackage, 0, len(rawPkgs))
	for _, rp := range rawPkgs {
		po, err := requireObject(rp, pkgAllowed)
		if err != nil {
			return ScanRequest{}, err
		}
		eco, err := optionalEcosystem(po, allowEcosystem)
		if err != nil {
			return ScanRequest{}, err
		}
		p, err := requirePackageName(po, "package")
		if err != nil {
			return ScanRequest{}, err
		}
		pk := PkgKey{Ecosystem: eco, Package: p}
		if seen[pk] {
			return ScanRequest{}, fmt.Errorf("duplicate package %s/%s in scan", eco, p)
		}
		seen[pk] = true
		ver, err := requireEcoVersion(po, "version", eco)
		if err != nil {
			return ScanRequest{}, err
		}
		pkgs = append(pkgs, ScanPackage{Ecosystem: eco, Package: p, Version: ver})
	}
	return ScanRequest{Day: day, Packages: pkgs}, nil
}

type ChangeRequest struct {
	Day         Day
	Criticality *int
	Windows     []int // nil if not supplied
}

func parseChangeRequest(v *jval) (ChangeRequest, error) {
	obj, err := requireObject(v, map[string]bool{
		"day":         true,
		"criticality": true,
		"windows":     true,
	})
	if err != nil {
		return ChangeRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return ChangeRequest{}, err
	}
	_, hasCrit := obj["criticality"]
	_, hasWin := obj["windows"]
	if !hasCrit && !hasWin {
		return ChangeRequest{}, errors.New("at least one of criticality or windows is required")
	}
	req := ChangeRequest{Day: day}
	if hasCrit {
		c, err := requireInt64(obj, "criticality", 1, 5, true)
		if err != nil {
			return ChangeRequest{}, err
		}
		ci := int(c)
		req.Criticality = &ci
	}
	if hasWin {
		w, err := parseWindows(obj["windows"])
		if err != nil {
			return ChangeRequest{}, err
		}
		req.Windows = w
	}
	return req, nil
}

type PlanRequest struct {
	Day   Day
	Slots int
}

func parsePlanRequest(v *jval) (PlanRequest, error) {
	obj, err := requireObject(v, map[string]bool{
		"day":   true,
		"slots": true,
	})
	if err != nil {
		return PlanRequest{}, err
	}
	day, err := requireDay(obj, "day")
	if err != nil {
		return PlanRequest{}, err
	}
	slots, err := requireInt64(obj, "slots", 0, 1000, true)
	if err != nil {
		return PlanRequest{}, err
	}
	return PlanRequest{Day: day, Slots: int(slots)}, nil
}

func parseResetData(v *jval) (ResetData, error) {
	obj, err := requireObject(v, map[string]bool{
		"teams":         true,
		"deployments":   true,
		"feed_token":    true,
		"scanner_token": true,
		"ops_token":     true,
	})
	if err != nil {
		return ResetData{}, err
	}
	feedTok, err := requireNonEmptyToken(obj, "feed_token")
	if err != nil {
		return ResetData{}, err
	}
	scannerTok, err := requireNonEmptyToken(obj, "scanner_token")
	if err != nil {
		return ResetData{}, err
	}
	opsTok, err := requireNonEmptyToken(obj, "ops_token")
	if err != nil {
		return ResetData{}, err
	}

	seenTokens := map[string]bool{}
	for _, t := range []string{feedTok, scannerTok, opsTok} {
		if seenTokens[t] {
			return ResetData{}, errors.New("duplicate token in reset")
		}
		seenTokens[t] = true
	}

	rawTeams, err := requireArray(obj, "teams")
	if err != nil {
		return ResetData{}, err
	}
	teamSet := make(map[string]bool, len(rawTeams))
	teams := make([]ResetTeam, 0, len(rawTeams))
	for _, rt := range rawTeams {
		to, err := requireObject(rt, map[string]bool{"team_id": true, "token": true})
		if err != nil {
			return ResetData{}, err
		}
		tid, err := requireID(to, "team_id")
		if err != nil {
			return ResetData{}, err
		}
		if teamSet[tid] {
			return ResetData{}, fmt.Errorf("duplicate team_id %q", tid)
		}
		teamSet[tid] = true
		tok, err := requireNonEmptyToken(to, "token")
		if err != nil {
			return ResetData{}, err
		}
		if seenTokens[tok] {
			return ResetData{}, errors.New("duplicate token in reset")
		}
		seenTokens[tok] = true
		teams = append(teams, ResetTeam{TeamID: tid, Token: tok})
	}

	rawDeps, err := requireArray(obj, "deployments")
	if err != nil {
		return ResetData{}, err
	}
	depSet := make(map[string]bool, len(rawDeps))
	deps := make([]ResetDeployment, 0, len(rawDeps))
	for _, rd := range rawDeps {
		do, err := requireObject(rd, map[string]bool{
			"deployment_id": true,
			"team_id":       true,
			"criticality":   true,
			"windows":       true,
		})
		if err != nil {
			return ResetData{}, err
		}
		did, err := requireID(do, "deployment_id")
		if err != nil {
			return ResetData{}, err
		}
		if depSet[did] {
			return ResetData{}, fmt.Errorf("duplicate deployment_id %q", did)
		}
		depSet[did] = true
		tid, err := requireID(do, "team_id")
		if err != nil {
			return ResetData{}, err
		}
		if !teamSet[tid] {
			return ResetData{}, fmt.Errorf("deployment %q references unknown team %q", did, tid)
		}
		crit, err := requireInt64(do, "criticality", 1, 5, true)
		if err != nil {
			return ResetData{}, err
		}
		win, err := parseWindows(do["windows"])
		if err != nil {
			return ResetData{}, err
		}
		deps = append(deps, ResetDeployment{
			DeploymentID: did,
			TeamID:       tid,
			Criticality:  int(crit),
			Windows:      win,
		})
	}

	return ResetData{
		Teams:        teams,
		Deployments:  deps,
		FeedToken:    feedTok,
		ScannerToken: scannerTok,
		OpsToken:     opsTok,
	}, nil
}
