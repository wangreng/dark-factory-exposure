package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const ExportSchema = "exposure-stage-1-v1"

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
	LastScanDay  *int64
}

type DeploymentView struct {
	DeploymentID string             `json:"deployment_id"`
	TeamID       string             `json:"team_id"`
	Criticality  int                `json:"criticality"`
	Windows      []int              `json:"windows"`
	Packages     []InstalledPackage `json:"packages"`
	LastScanDay  *int64             `json:"last_scan_day"`
}

type Advisory struct {
	AdvisoryID   string
	Package      string
	Ranges       []Range
	Severity     int
	Likelihood   int
	PublishedDay int64
	ExploitedDay *int64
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
	PublishedDay int64   `json:"published_day"`
	ExploitedDay *int64  `json:"exploited_day"`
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
	OpenedDay    int64
	FixBy        int64
}

type ExposureView struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    int64  `json:"opened_day"`
	FixBy        int64  `json:"fix_by"`
	Exploited    bool   `json:"exploited"`
	Overdue      bool   `json:"overdue"`
}

type Upgrade struct {
	DeploymentID string `json:"deployment_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
}

type Plan struct {
	Day      int64     `json:"day"`
	Slots    int       `json:"slots"`
	Upgrades []Upgrade `json:"upgrades"`
}

type SummaryView struct {
	Day           int64 `json:"day"`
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
