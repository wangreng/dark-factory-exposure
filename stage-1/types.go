package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

const ExportSchema = "exposure-stage-1-v1"

const (
	errMsgStaleTime        = "day is older than highest accepted day"
	errMsgUnknownTeam      = "unknown team_id"
	errMsgTokenTaken       = "token already used"
	errMsgAlreadyReleased  = "package version already released"
	errMsgAlreadyExists    = "advisory_id already exists"
	errMsgAlreadyExploited = "advisory already flagged exploited"
	errMsgUnknownRelease   = "package version has not been released"
	errMsgAlreadyPlanned   = "plan already exists for day"
)

var bigSeven = big.NewInt(7)

// Day represents an exact arbitrary-precision non-negative integer day.
type Day struct {
	n *big.Int
}

func DayZero() Day {
	return Day{n: big.NewInt(0)}
}

func NewDay(v int64) Day {
	if v < 0 {
		panic("negative day")
	}
	return Day{n: big.NewInt(v)}
}

func ParseDayString(s string) (Day, error) {
	if !nonNegIntReg.MatchString(s) {
		return Day{}, fmt.Errorf("invalid non-negative integer day %q", s)
	}
	bi, ok := new(big.Int).SetString(s, 10)
	if !ok || bi.Sign() < 0 {
		return Day{}, fmt.Errorf("invalid day %q", s)
	}
	return Day{n: bi}, nil
}

func (d Day) bigInt() *big.Int {
	if d.n == nil {
		return big.NewInt(0)
	}
	return d.n
}

func (d Day) Clone() Day {
	return Day{n: new(big.Int).Set(d.bigInt())}
}

func (d Day) Ptr() *Day {
	c := d.Clone()
	return &c
}

func (d Day) String() string {
	return d.bigInt().String()
}

func (d Day) Cmp(o Day) int {
	return d.bigInt().Cmp(o.bigInt())
}

func (d Day) Equal(o Day) bool {
	return d.Cmp(o) == 0
}

func (d Day) AddInt64(delta int64) Day {
	sum := new(big.Int).Add(d.bigInt(), big.NewInt(delta))
	return Day{n: sum}
}

func (d Day) Mod7() int {
	rem := new(big.Int).Mod(d.bigInt(), bigSeven)
	return int(rem.Int64())
}

func (d Day) MarshalJSON() ([]byte, error) {
	return []byte(d.String()), nil
}

func (d *Day) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	parsed, err := ParseDayString(s)
	if err != nil {
		return errors.New("invalid day JSON value")
	}
	*d = parsed
	return nil
}

// Version represents a MAJOR.MINOR.PATCH semantic version with 0..999999999 components.
type Version struct {
	Major int64
	Minor int64
	Patch int64
	Raw   string
}

func ParseVersion(s string) (Version, bool) {
	if !versionRegex.MatchString(s) {
		return Version{}, false
	}
	parts := strings.Split(s, ".")
	maj, err1 := strconv.ParseInt(parts[0], 10, 64)
	min, err2 := strconv.ParseInt(parts[1], 10, 64)
	pat, err3 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return Version{}, false
	}
	return Version{Major: maj, Minor: min, Patch: pat, Raw: s}, true
}

func (v Version) String() string {
	if v.Raw != "" {
		return v.Raw
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

func (v Version) Compare(o Version) int {
	if v.Major != o.Major {
		if v.Major < o.Major {
			return -1
		}
		return 1
	}
	if v.Minor != o.Minor {
		if v.Minor < o.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != o.Patch {
		if v.Patch < o.Patch {
			return -1
		}
		return 1
	}
	return 0
}

type Range struct {
	Introduced *string `json:"introduced"`
	Fixed      *string `json:"fixed"`

	introVer *Version
	fixedVer *Version
}

func (r Range) Contains(v Version) bool {
	if r.introVer != nil && v.Compare(*r.introVer) < 0 {
		return false
	}
	if r.fixedVer != nil && v.Compare(*r.fixedVer) >= 0 {
		return false
	}
	return true
}

func (r Range) Clone() Range {
	c := Range{}
	if r.Introduced != nil {
		s := *r.Introduced
		c.Introduced = &s
	}
	if r.Fixed != nil {
		s := *r.Fixed
		c.Fixed = &s
	}
	if r.introVer != nil {
		v := *r.introVer
		c.introVer = &v
	}
	if r.fixedVer != nil {
		v := *r.fixedVer
		c.fixedVer = &v
	}
	return c
}

type Caller struct {
	Role   string // "feed", "scanner", "ops", "team"
	TeamID string // set when Role == "team"
}

func (c Caller) ID() string {
	if c.Role == "team" {
		return "team:" + c.TeamID
	}
	return c.Role
}

type ResetTeam struct {
	TeamID string `json:"team_id"`
	Token  string `json:"token"`
}

type ResetDeployment struct {
	DeploymentID string `json:"deployment_id"`
	TeamID       string `json:"team_id"`
	Criticality  int    `json:"criticality"`
	Windows      []int  `json:"windows"`
}

type ResetData struct {
	Teams        []ResetTeam       `json:"teams"`
	Deployments  []ResetDeployment `json:"deployments"`
	FeedToken    string            `json:"feed_token"`
	ScannerToken string            `json:"scanner_token"`
	OpsToken     string            `json:"ops_token"`
}

type InstalledPackage struct {
	Package string `json:"package"`
	Version string `json:"version"`
}

type Deployment struct {
	DeploymentID string
	TeamID       string
	Criticality  int
	Windows      []int
	Packages     map[string]Version // package -> version
	LastScanDay  *Day
}

type DeploymentView struct {
	DeploymentID string             `json:"deployment_id"`
	TeamID       string             `json:"team_id"`
	Criticality  int                `json:"criticality"`
	Windows      []int              `json:"windows"`
	Packages     []InstalledPackage `json:"packages"`
	LastScanDay  *Day               `json:"last_scan_day"`
}

type Advisory struct {
	AdvisoryID   string
	Package      string
	Ranges       []Range
	Severity     int
	Likelihood   int
	PublishedDay Day
	ExploitedDay *Day
}

func (a *Advisory) Matches(v Version) bool {
	for _, r := range a.Ranges {
		if r.Contains(v) {
			return true
		}
	}
	return false
}

type AdvisoryView struct {
	AdvisoryID   string  `json:"advisory_id"`
	Package      string  `json:"package"`
	Ranges       []Range `json:"ranges"`
	Severity     int     `json:"severity"`
	Likelihood   int     `json:"likelihood"`
	PublishedDay Day     `json:"published_day"`
	ExploitedDay *Day    `json:"exploited_day"`
}

type ExposureKey struct {
	DeploymentID string
	AdvisoryID   string
}

type Exposure struct {
	DeploymentID string
	AdvisoryID   string
	Package      string
	Version      Version
	OpenedDay    Day
	FixBy        Day
}

type ExposureView struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    Day    `json:"opened_day"`
	FixBy        Day    `json:"fix_by"`
	Exploited    bool   `json:"exploited"`
	Overdue      bool   `json:"overdue"`
}

type Upgrade struct {
	DeploymentID string `json:"deployment_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
}

type Plan struct {
	Day      Day       `json:"day"`
	Slots    int       `json:"slots"`
	Upgrades []Upgrade `json:"upgrades"`
}

type SummaryView struct {
	Day           Day   `json:"day"`
	OpenExposures int   `json:"open_exposures"`
	Overdue       int   `json:"overdue"`
	ExploitedOpen int   `json:"exploited_open"`
	Risk          int64 `json:"risk"`
}

type IdempotencyKey struct {
	CallerID string
	Key      string
}

type IdempotencyRecord struct {
	CallerID      string          `json:"caller_id"`
	Key           string          `json:"key"`
	Path          string          `json:"path"`
	CanonicalBody string          `json:"canonical_body"`
	Status        int             `json:"status"`
	ResponseJSON  json.RawMessage `json:"response_json"`
}

type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func makeErrorJSON(code, message string) json.RawMessage {
	b, _ := json.Marshal(ErrorBody{Error: ErrorDetail{Code: code, Message: message}})
	return b
}

func slaDays(severity int) int64 {
	switch {
	case severity >= 90:
		return 7
	case severity >= 70:
		return 30
	case severity >= 40:
		return 90
	default:
		return 180
	}
}
