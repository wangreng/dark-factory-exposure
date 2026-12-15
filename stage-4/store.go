package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Event payload structs for append-only event log and export/import.

type TokenRotatedPayload struct {
	Role   string `json:"role,omitempty"`
	TeamID string `json:"team_id,omitempty"`
	Token  string `json:"token"`
	Day    Day    `json:"day"`
}

type ReleasePayload struct {
	Ecosystem string               `json:"ecosystem"`
	Package   string               `json:"package"`
	Version   string               `json:"version"`
	Day       Day                  `json:"day"`
	Requires  []ReleaseRequirement `json:"requires"`
}

type Stage2ReleasePayload struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Day       Day    `json:"day"`
}

type Stage1ReleasePayload struct {
	Package string `json:"package"`
	Version string `json:"version"`
	Day     Day    `json:"day"`
}

type YankPayload struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Day       Day    `json:"day"`
}

type FreezePayload struct {
	DeploymentID string `json:"deployment_id"`
	From         Day    `json:"from"`
	Until        Day    `json:"until"`
	Day          Day    `json:"day"`
}

type AdvisoryPayload struct {
	AdvisoryID string  `json:"advisory_id"`
	Ecosystem  string  `json:"ecosystem"`
	Package    string  `json:"package"`
	Ranges     []Range `json:"ranges"`
	Severity   int     `json:"severity"`
	Likelihood int     `json:"likelihood"`
	Day        Day     `json:"day"`
}

type AdvisoryExploitedPayload struct {
	AdvisoryID string `json:"advisory_id"`
	Day        Day    `json:"day"`
	Since      *Day   `json:"since,omitempty"`
}

type AdvisoryAmendedPayload struct {
	AdvisoryID string  `json:"advisory_id"`
	Day        Day     `json:"day"`
	Ranges     []Range `json:"ranges,omitempty"`
	Severity   *int    `json:"severity,omitempty"`
}

type AdvisoryWithdrawnPayload struct {
	AdvisoryID string `json:"advisory_id"`
	Day        Day    `json:"day"`
}

type AcceptancePayload struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	From         Day    `json:"from"`
	Until        Day    `json:"until"`
}

type ScanPayload struct {
	DeploymentID string             `json:"deployment_id"`
	Day          Day                `json:"day"`
	Packages     []InstalledPackage `json:"packages"`
}

type DeploymentChangePayload struct {
	DeploymentID string `json:"deployment_id"`
	Day          Day    `json:"day"`
	Criticality  *int   `json:"criticality,omitempty"`
	Windows      []int  `json:"windows,omitempty"`
}

type Event struct {
	Type              string                    `json:"type"`
	OriginStage       int                       `json:"origin_stage,omitempty"`
	MinAsOfDay        *Day                      `json:"min_as_of_day,omitempty"` // on-disk "import" marker only
	MinKnownDay       *Day                      `json:"min_known_day,omitempty"` // on-disk "import" marker only
	Reset             *ResetData                `json:"reset,omitempty"`
	Import            []Event                   `json:"import,omitempty"`
	Idempotency       *IdempotencyRecord        `json:"idempotency,omitempty"`
	TokenRotated      *TokenRotatedPayload      `json:"token_rotated,omitempty"`
	ReleasePublished  *ReleasePayload           `json:"release_published,omitempty"`
	ReleaseYanked     *YankPayload              `json:"release_yanked,omitempty"`
	FreezeCreated     *FreezePayload            `json:"freeze_created,omitempty"`
	AdvisoryPublished *AdvisoryPayload          `json:"advisory_published,omitempty"`
	AdvisoryAmended   *AdvisoryAmendedPayload   `json:"advisory_amended,omitempty"`
	AdvisoryWithdrawn *AdvisoryWithdrawnPayload `json:"advisory_withdrawn,omitempty"`
	AdvisoryExploited *AdvisoryExploitedPayload `json:"advisory_exploited,omitempty"`
	AcceptanceCreated *AcceptancePayload        `json:"acceptance_created,omitempty"`
	ScanReported      *ScanPayload              `json:"scan_reported,omitempty"`
	DeploymentChanged *DeploymentChangePayload  `json:"deployment_changed,omitempty"`
	PlanCreated       *Plan                     `json:"plan_created,omitempty"`
}

type ExportDocument struct {
	Schema      string  `json:"schema"`
	MinAsOfDay  Day     `json:"min_as_of_day"`
	MinKnownDay Day     `json:"min_known_day"`
	Events      []Event `json:"events"`
}

// State holds the derived in-memory state for the current epoch.
type State struct {
	Teams              map[string]bool
	Deployments        map[string]*Deployment
	ActiveTokens       map[string]Caller
	SeenTokens         map[string]bool
	CallerToken        map[string]string
	HighestAcceptedDay Day
	MinAsOfDay         Day
	MinKnownDay        Day
	Releases           map[PkgKey]map[string]*ReleaseRecord // canonical version -> release record
	ReleaseList        map[PkgKey][]*ReleaseRecord          // sorted ascending by version
	Advisories         map[string]*Advisory
	AdvisoriesByPkg    map[PkgKey][]*Advisory
	Exposures          map[ExposureKey]*Exposure
	Acceptances        map[ExposureKey][]Acceptance
	Plans              map[string]*Plan
	Idempotency        map[IdempotencyKey]*IdempotencyRecord
	EpochEvents        []Event
	PrefixMaxDay       []Day
}

func newEmptyState() *State {
	return &State{
		Teams:              make(map[string]bool),
		Deployments:        make(map[string]*Deployment),
		ActiveTokens:       make(map[string]Caller),
		SeenTokens:         make(map[string]bool),
		CallerToken:        make(map[string]string),
		HighestAcceptedDay: DayZero(),
		MinAsOfDay:         DayZero(),
		MinKnownDay:        DayZero(),
		Releases:           make(map[PkgKey]map[string]*ReleaseRecord),
		ReleaseList:        make(map[PkgKey][]*ReleaseRecord),
		Advisories:         make(map[string]*Advisory),
		AdvisoriesByPkg:    make(map[PkgKey][]*Advisory),
		Exposures:          make(map[ExposureKey]*Exposure),
		Acceptances:        make(map[ExposureKey][]Acceptance),
		Plans:              make(map[string]*Plan),
		Idempotency:        make(map[IdempotencyKey]*IdempotencyRecord),
		EpochEvents:        make([]Event, 0),
		PrefixMaxDay:       make([]Day, 0),
	}
}

func (s *State) applyReset(rd *ResetData) {
	ns := newEmptyState()

	ns.ActiveTokens[rd.FeedToken] = Caller{Role: "feed"}
	ns.SeenTokens[rd.FeedToken] = true
	ns.CallerToken["feed"] = rd.FeedToken

	ns.ActiveTokens[rd.ScannerToken] = Caller{Role: "scanner"}
	ns.SeenTokens[rd.ScannerToken] = true
	ns.CallerToken["scanner"] = rd.ScannerToken

	ns.ActiveTokens[rd.OpsToken] = Caller{Role: "ops"}
	ns.SeenTokens[rd.OpsToken] = true
	ns.CallerToken["ops"] = rd.OpsToken

	for _, t := range rd.Teams {
		ns.Teams[t.TeamID] = true
		c := Caller{Role: "team", TeamID: t.TeamID}
		ns.ActiveTokens[t.Token] = c
		ns.SeenTokens[t.Token] = true
		ns.CallerToken[c.ID()] = t.Token
	}

	for _, d := range rd.Deployments {
		win := make([]int, len(d.Windows))
		copy(win, d.Windows)
		ns.Deployments[d.DeploymentID] = &Deployment{
			DeploymentID: d.DeploymentID,
			TeamID:       d.TeamID,
			Criticality:  d.Criticality,
			Windows:      win,
			Packages:     make(map[PkgKey]EcoVersion),
			LastScanDay:  nil,
			Freezes:      make([]Freeze, 0),
		}
	}

	*s = *ns
}

func (s *State) recordIdempotency(rec *IdempotencyRecord) {
	if rec == nil {
		return
	}
	cp := *rec
	cp.ResponseJSON = append(json.RawMessage(nil), rec.ResponseJSON...)
	s.Idempotency[IdempotencyKey{CallerID: cp.CallerID, Key: cp.Key}] = &cp
}

func (s *State) advanceDay(d Day) {
	if d.Cmp(s.HighestAcceptedDay) > 0 {
		s.HighestAcceptedDay = d.Clone()
	}
}

func (s *State) appendEpochEvent(ev Event) {
	s.EpochEvents = append(s.EpochEvents, ev)
	prev := DayZero()
	if len(s.PrefixMaxDay) > 0 {
		prev = s.PrefixMaxDay[len(s.PrefixMaxDay)-1]
	}
	if d, ok := eventAcceptedDay(ev); ok && d.Cmp(prev) > 0 {
		prev = d.Clone()
	} else {
		prev = prev.Clone()
	}
	s.PrefixMaxDay = append(s.PrefixMaxDay, prev)
}

func parseEventRanges(eco string, raw []Range) ([]Range, error) {
	ranges := make([]Range, len(raw))
	for i, r := range raw {
		c := r.Clone()
		if c.Introduced != nil {
			v, ok := ParseEcoVersion(eco, *c.Introduced)
			if !ok {
				return nil, errors.New("invalid introduced version")
			}
			c.introVer = &v
		}
		if c.Fixed != nil {
			v, ok := ParseEcoVersion(eco, *c.Fixed)
			if !ok {
				return nil, errors.New("invalid fixed version")
			}
			c.fixedVer = &v
		}
		if c.introVer != nil && c.fixedVer != nil && c.introVer.Compare(*c.fixedVer) >= 0 {
			return nil, errors.New("introduced must be older than fixed")
		}
		ranges[i] = c
	}
	return ranges, nil
}

func (s *State) applyTokenRotated(p *TokenRotatedPayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in token_rotated")
	}
	var target Caller
	if p.Role != "" {
		target = Caller{Role: p.Role}
	} else {
		if !s.Teams[p.TeamID] {
			return fmt.Errorf("unknown team_id %q", p.TeamID)
		}
		target = Caller{Role: "team", TeamID: p.TeamID}
	}
	if s.SeenTokens[p.Token] {
		return errors.New("token already seen")
	}
	if oldTok, ok := s.CallerToken[target.ID()]; ok {
		delete(s.ActiveTokens, oldTok)
	}
	s.ActiveTokens[p.Token] = target
	s.SeenTokens[p.Token] = true
	s.CallerToken[target.ID()] = p.Token
	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyReleasePublished(p *ReleasePayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in release_published")
	}
	eco := p.Ecosystem
	if eco == "" {
		eco = EcoPlain
	}
	ver, ok := ParseEcoVersion(eco, p.Version)
	if !ok {
		return errors.New("invalid version in release_published")
	}
	pk := PkgKey{Ecosystem: eco, Package: p.Package}
	if s.Releases[pk] == nil {
		s.Releases[pk] = make(map[string]*ReleaseRecord)
	}
	if _, exists := s.Releases[pk][ver.Canonical]; exists {
		return errors.New("duplicate release")
	}
	reqs := make([]ReleaseRequirement, len(p.Requires))
	for i, rr := range p.Requires {
		c := rr.Range.Clone()
		if c.Introduced != nil {
			v, ok := ParseEcoVersion(eco, *c.Introduced)
			if !ok {
				return errors.New("invalid requirement introduced version")
			}
			c.introVer = &v
		}
		if c.Fixed != nil {
			v, ok := ParseEcoVersion(eco, *c.Fixed)
			if !ok {
				return errors.New("invalid requirement fixed version")
			}
			c.fixedVer = &v
		}
		if c.introVer != nil && c.fixedVer != nil && c.introVer.Compare(*c.fixedVer) >= 0 {
			return errors.New("requirement introduced must be older than fixed")
		}
		reqs[i] = ReleaseRequirement{Package: rr.Package, Range: c}
	}
	rec := &ReleaseRecord{
		Ecosystem: eco,
		Package:   p.Package,
		Version:   ver,
		Raw:       p.Version,
		Day:       p.Day.Clone(),
		Yanked:    false,
		Requires:  reqs,
	}
	s.Releases[pk][ver.Canonical] = rec
	list := s.ReleaseList[pk]
	idx := sort.Search(len(list), func(i int) bool {
		return list[i].Version.Compare(ver) >= 0
	})
	list = append(list, nil)
	copy(list[idx+1:], list[idx:])
	list[idx] = rec
	s.ReleaseList[pk] = list

	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyReleaseYanked(p *YankPayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in release_yanked")
	}
	eco := p.Ecosystem
	if eco == "" {
		eco = EcoPlain
	}
	ver, ok := ParseEcoVersion(eco, p.Version)
	if !ok {
		return errors.New("invalid version in release_yanked")
	}
	pk := PkgKey{Ecosystem: eco, Package: p.Package}
	rec, exists := s.Releases[pk][ver.Canonical]
	if !exists {
		return errors.New("unknown release in release_yanked")
	}
	if rec.Yanked {
		return errors.New("release already yanked")
	}
	rec.Yanked = true
	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyFreezeCreated(p *FreezePayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in freeze_created")
	}
	if p.From.Cmp(p.Day) < 0 || p.Until.Cmp(p.From) < 0 {
		return errors.New("invalid freeze day bounds")
	}
	dep, ok := s.Deployments[p.DeploymentID]
	if !ok {
		return fmt.Errorf("unknown deployment %q in freeze_created", p.DeploymentID)
	}
	dep.Freezes = append(dep.Freezes, Freeze{
		DeploymentID: p.DeploymentID,
		From:         p.From.Clone(),
		Until:        p.Until.Clone(),
		Day:          p.Day.Clone(),
	})
	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyAdvisoryPublished(p *AdvisoryPayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in advisory_published")
	}
	if _, exists := s.Advisories[p.AdvisoryID]; exists {
		return errors.New("duplicate advisory_id")
	}
	eco := p.Ecosystem
	if eco == "" {
		eco = EcoPlain
	}
	ranges := make([]Range, len(p.Ranges))
	for i, r := range p.Ranges {
		c := r.Clone()
		if c.Introduced != nil {
			v, ok := ParseEcoVersion(eco, *c.Introduced)
			if !ok {
				return errors.New("invalid introduced version")
			}
			c.introVer = &v
		}
		if c.Fixed != nil {
			v, ok := ParseEcoVersion(eco, *c.Fixed)
			if !ok {
				return errors.New("invalid fixed version")
			}
			c.fixedVer = &v
		}
		if c.introVer != nil && c.fixedVer != nil && c.introVer.Compare(*c.fixedVer) >= 0 {
			return errors.New("introduced must be older than fixed")
		}
		ranges[i] = c
	}
	adv := &Advisory{
		AdvisoryID:   p.AdvisoryID,
		Ecosystem:    eco,
		Package:      p.Package,
		Ranges:       ranges,
		Severity:     p.Severity,
		Likelihood:   p.Likelihood,
		PublishedDay: p.Day.Clone(),
		ExploitedDay: nil,
	}
	pk := adv.PkgKey()
	s.Advisories[adv.AdvisoryID] = adv
	s.AdvisoriesByPkg[pk] = append(s.AdvisoriesByPkg[pk], adv)

	fixBy := p.Day.AddInt64(slaDays(adv.Severity))
	for _, dep := range s.Deployments {
		if ver, installed := dep.Packages[pk]; installed && adv.Matches(ver) {
			key := ExposureKey{DeploymentID: dep.DeploymentID, AdvisoryID: adv.AdvisoryID}
			s.Exposures[key] = &Exposure{
				DeploymentID: dep.DeploymentID,
				AdvisoryID:   adv.AdvisoryID,
				Ecosystem:    eco,
				Package:      adv.Package,
				Version:      ver,
				OpenedDay:    p.Day.Clone(),
				FixBy:        fixBy.Clone(),
			}
		}
	}

	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyAdvisoryExploited(p *AdvisoryExploitedPayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in advisory_exploited")
	}
	adv, ok := s.Advisories[p.AdvisoryID]
	if !ok {
		return fmt.Errorf("unknown advisory %q", p.AdvisoryID)
	}
	if adv.WithdrawnDay != nil {
		return errors.New("advisory has been withdrawn")
	}
	if adv.ExploitedDay != nil {
		return errors.New("advisory already exploited")
	}
	effDay := p.Day
	if p.Since != nil {
		if p.Since.Cmp(p.Day) > 0 {
			return errors.New("since exceeds day in advisory_exploited")
		}
		if p.Since.Cmp(adv.PublishedDay) < 0 {
			return errors.New("since before publication in advisory_exploited")
		}
		effDay = *p.Since
	}
	adv.ExploitedDay = effDay.Ptr()
	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyAdvisoryAmended(p *AdvisoryAmendedPayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in advisory_amended")
	}
	adv, ok := s.Advisories[p.AdvisoryID]
	if !ok {
		return fmt.Errorf("unknown advisory %q", p.AdvisoryID)
	}
	if adv.WithdrawnDay != nil {
		return errors.New("advisory has been withdrawn")
	}
	if len(p.Ranges) == 0 && p.Severity == nil {
		return errors.New("amendment must specify ranges or severity")
	}
	var newRanges []Range
	if len(p.Ranges) > 0 {
		var err error
		newRanges, err = parseEventRanges(adv.Ecosystem, p.Ranges)
		if err != nil {
			return err
		}
	}
	if p.Severity != nil {
		if *p.Severity < 0 || *p.Severity > 100 {
			return errors.New("invalid severity in advisory_amended")
		}
		adv.Severity = *p.Severity
	}
	if len(newRanges) > 0 {
		adv.Ranges = newRanges
		pk := adv.PkgKey()
		for _, dep := range s.Deployments {
			ver, installed := dep.Packages[pk]
			key := ExposureKey{DeploymentID: dep.DeploymentID, AdvisoryID: adv.AdvisoryID}
			if installed && adv.Matches(ver) {
				if existing, open := s.Exposures[key]; open {
					existing.Version = ver
					existing.FixBy = existing.OpenedDay.AddInt64(slaDays(adv.Severity))
				} else {
					s.Exposures[key] = &Exposure{
						DeploymentID: dep.DeploymentID,
						AdvisoryID:   adv.AdvisoryID,
						Ecosystem:    adv.Ecosystem,
						Package:      adv.Package,
						Version:      ver,
						OpenedDay:    p.Day.Clone(),
						FixBy:        p.Day.AddInt64(slaDays(adv.Severity)),
					}
				}
			} else {
				delete(s.Exposures, key)
			}
		}
	} else if p.Severity != nil {
		// Refresh cached FixBy on open exposures for this advisory.
		for _, exp := range s.Exposures {
			if exp.AdvisoryID == adv.AdvisoryID {
				exp.FixBy = exp.OpenedDay.AddInt64(slaDays(adv.Severity))
			}
		}
	}
	adv.AmendedDay = p.Day.Ptr()
	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyAdvisoryWithdrawn(p *AdvisoryWithdrawnPayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in advisory_withdrawn")
	}
	adv, ok := s.Advisories[p.AdvisoryID]
	if !ok {
		return fmt.Errorf("unknown advisory %q", p.AdvisoryID)
	}
	if adv.WithdrawnDay != nil {
		return errors.New("advisory already withdrawn")
	}
	adv.WithdrawnDay = p.Day.Ptr()
	for key := range s.Exposures {
		if key.AdvisoryID == adv.AdvisoryID {
			delete(s.Exposures, key)
		}
	}
	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyAcceptanceCreated(p *AcceptancePayload) error {
	if p.From.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in acceptance_created")
	}
	if p.Until.Cmp(p.From) < 0 {
		return errors.New("until before from in acceptance_created")
	}
	if _, ok := s.Deployments[p.DeploymentID]; !ok {
		return fmt.Errorf("unknown deployment %q in acceptance_created", p.DeploymentID)
	}
	key := ExposureKey{DeploymentID: p.DeploymentID, AdvisoryID: p.AdvisoryID}
	s.Acceptances[key] = append(s.Acceptances[key], Acceptance{
		DeploymentID: p.DeploymentID,
		AdvisoryID:   p.AdvisoryID,
		From:         p.From.Clone(),
		Until:        p.Until.Clone(),
	})
	s.advanceDay(p.From)
	return nil
}

func (s *State) applyScanReported(p *ScanPayload) error {
	if p.Day.AddInt64(14).Cmp(s.HighestAcceptedDay) < 0 || p.Day.Cmp(s.MinKnownDay) < 0 {
		return errors.New("stale day in scan_reported")
	}
	dep, ok := s.Deployments[p.DeploymentID]
	if !ok {
		return fmt.Errorf("unknown deployment %q", p.DeploymentID)
	}
	newPkgs := make(map[PkgKey]EcoVersion, len(p.Packages))
	for _, ip := range p.Packages {
		eco := ip.Ecosystem
		if eco == "" {
			eco = EcoPlain
		}
		ver, ok := ParseEcoVersion(eco, ip.Version)
		if !ok {
			return errors.New("invalid version in scan")
		}
		pk := PkgKey{Ecosystem: eco, Package: ip.Package}
		if _, released := s.Releases[pk][ver.Canonical]; !released {
			return fmt.Errorf("unreleased package %s/%s@%s", eco, ip.Package, ip.Version)
		}
		newPkgs[pk] = ver
	}

	// Late scan (day < HighestAcceptedDay): applyEvent appends to EpochEvents then calls
	// recomputeDeploymentTimeline for this deployment.
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return nil
	}

	affectedPkgs := make(map[PkgKey]bool, len(dep.Packages)+len(newPkgs))
	for pk := range dep.Packages {
		affectedPkgs[pk] = true
	}
	for pk := range newPkgs {
		affectedPkgs[pk] = true
	}

	dep.Packages = newPkgs
	dep.LastScanDay = p.Day.Ptr()

	for pk := range affectedPkgs {
		ver, installed := newPkgs[pk]
		for _, adv := range s.AdvisoriesByPkg[pk] {
			key := ExposureKey{DeploymentID: dep.DeploymentID, AdvisoryID: adv.AdvisoryID}
			if installed && adv.Matches(ver) {
				if existing, open := s.Exposures[key]; open {
					existing.Version = ver
				} else {
					s.Exposures[key] = &Exposure{
						DeploymentID: dep.DeploymentID,
						AdvisoryID:   adv.AdvisoryID,
						Ecosystem:    pk.Ecosystem,
						Package:      pk.Package,
						Version:      ver,
						OpenedDay:    p.Day.Clone(),
						FixBy:        p.Day.AddInt64(slaDays(adv.Severity)),
					}
				}
			} else {
				delete(s.Exposures, key)
			}
		}
	}

	s.advanceDay(p.Day)
	return nil
}

// recomputeDeploymentTimeline replays all scans of depID and all advisory publish/amend/withdraw
// events in exact (day, arrival_seq) moment order to update dep.Packages, dep.LastScanDay,
// and s.Exposures for depID after a late scan arrives.
func (s *State) recomputeDeploymentTimeline(depID string) {
	dep := s.Deployments[depID]
	if dep == nil {
		return
	}
	type tlItem struct {
		day Day
		seq int
		ev  Event
	}
	var items []tlItem
	for i, ev := range s.EpochEvents {
		switch ev.Type {
		case "scan_reported":
			if ev.ScanReported != nil && ev.ScanReported.DeploymentID == depID {
				items = append(items, tlItem{day: ev.ScanReported.Day, seq: i, ev: ev})
			}
		case "advisory_published":
			if ev.AdvisoryPublished != nil {
				items = append(items, tlItem{day: ev.AdvisoryPublished.Day, seq: i, ev: ev})
			}
		case "advisory_amended":
			if ev.AdvisoryAmended != nil {
				items = append(items, tlItem{day: ev.AdvisoryAmended.Day, seq: i, ev: ev})
			}
		case "advisory_withdrawn":
			if ev.AdvisoryWithdrawn != nil {
				items = append(items, tlItem{day: ev.AdvisoryWithdrawn.Day, seq: i, ev: ev})
			}
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if c := items[i].day.Cmp(items[j].day); c != 0 {
			return c < 0
		}
		return items[i].seq < items[j].seq
	})

	rangesMatch := func(ranges []Range, v EcoVersion) bool {
		for _, r := range ranges {
			if r.Contains(v) {
				return true
			}
		}
		return false
	}

	type tlAdv struct {
		pk        PkgKey
		ranges    []Range
		withdrawn bool
	}
	advs := make(map[string]*tlAdv)
	advsByPkg := make(map[PkgKey][]string)
	depPkgs := make(map[PkgKey]EcoVersion)
	var lastScan *Day
	openExp := make(map[string]*Exposure)

	for _, it := range items {
		switch it.ev.Type {
		case "scan_reported":
			p := it.ev.ScanReported
			newPkgs := make(map[PkgKey]EcoVersion, len(p.Packages))
			for _, ip := range p.Packages {
				eco := ip.Ecosystem
				if eco == "" {
					eco = EcoPlain
				}
				ver, ok := ParseEcoVersion(eco, ip.Version)
				if !ok {
					continue
				}
				newPkgs[PkgKey{Ecosystem: eco, Package: ip.Package}] = ver
			}
			affected := make(map[PkgKey]bool, len(depPkgs)+len(newPkgs))
			for pk := range depPkgs {
				affected[pk] = true
			}
			for pk := range newPkgs {
				affected[pk] = true
			}
			depPkgs = newPkgs
			if lastScan == nil || p.Day.Cmp(*lastScan) > 0 {
				lastScan = p.Day.Ptr()
			}
			for pk := range affected {
				ver, installed := newPkgs[pk]
				for _, advID := range advsByPkg[pk] {
					ta := advs[advID]
					if installed && !ta.withdrawn && rangesMatch(ta.ranges, ver) {
						if existing, open := openExp[advID]; open {
							existing.Version = ver
						} else {
							openExp[advID] = &Exposure{
								DeploymentID: depID,
								AdvisoryID:   advID,
								Ecosystem:    pk.Ecosystem,
								Package:      pk.Package,
								Version:      ver,
								OpenedDay:    p.Day.Clone(),
							}
						}
					} else {
						delete(openExp, advID)
					}
				}
			}

		case "advisory_published":
			p := it.ev.AdvisoryPublished
			eco := p.Ecosystem
			if eco == "" {
				eco = EcoPlain
			}
			rngs, err := parseEventRanges(eco, p.Ranges)
			if err != nil {
				continue
			}
			pk := PkgKey{Ecosystem: eco, Package: p.Package}
			ta := &tlAdv{pk: pk, ranges: rngs}
			advs[p.AdvisoryID] = ta
			advsByPkg[pk] = append(advsByPkg[pk], p.AdvisoryID)
			if ver, installed := depPkgs[pk]; installed && rangesMatch(rngs, ver) {
				openExp[p.AdvisoryID] = &Exposure{
					DeploymentID: depID,
					AdvisoryID:   p.AdvisoryID,
					Ecosystem:    eco,
					Package:      p.Package,
					Version:      ver,
					OpenedDay:    p.Day.Clone(),
				}
			}

		case "advisory_amended":
			p := it.ev.AdvisoryAmended
			ta := advs[p.AdvisoryID]
			if ta == nil || ta.withdrawn {
				continue
			}
			if len(p.Ranges) > 0 {
				rngs, err := parseEventRanges(ta.pk.Ecosystem, p.Ranges)
				if err != nil {
					continue
				}
				ta.ranges = rngs
				ver, installed := depPkgs[ta.pk]
				if installed && rangesMatch(rngs, ver) {
					if existing, open := openExp[p.AdvisoryID]; open {
						existing.Version = ver
					} else {
						openExp[p.AdvisoryID] = &Exposure{
							DeploymentID: depID,
							AdvisoryID:   p.AdvisoryID,
							Ecosystem:    ta.pk.Ecosystem,
							Package:      ta.pk.Package,
							Version:      ver,
							OpenedDay:    p.Day.Clone(),
						}
					}
				} else {
					delete(openExp, p.AdvisoryID)
				}
			}

		case "advisory_withdrawn":
			p := it.ev.AdvisoryWithdrawn
			if ta := advs[p.AdvisoryID]; ta != nil {
				ta.withdrawn = true
			}
			delete(openExp, p.AdvisoryID)
		}
	}

	dep.Packages = depPkgs
	dep.LastScanDay = lastScan

	for key := range s.Exposures {
		if key.DeploymentID == depID {
			delete(s.Exposures, key)
		}
	}
	for advID, exp := range openExp {
		adv := s.Advisories[advID]
		exp.FixBy = exp.OpenedDay.AddInt64(slaDays(adv.Severity))
		s.Exposures[ExposureKey{DeploymentID: depID, AdvisoryID: advID}] = exp
	}
}

func (s *State) applyDeploymentChanged(p *DeploymentChangePayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in deployment_changed")
	}
	dep, ok := s.Deployments[p.DeploymentID]
	if !ok {
		return fmt.Errorf("unknown deployment %q", p.DeploymentID)
	}
	if p.Criticality != nil {
		dep.Criticality = *p.Criticality
	}
	if p.Windows != nil {
		win := make([]int, len(p.Windows))
		copy(win, p.Windows)
		dep.Windows = win
	}
	s.advanceDay(p.Day)
	return nil
}

type depPkgKey struct {
	depID string
	eco   string
	pkg   string
}

type sharedSlotKey struct {
	eco   string
	pkg   string
	canon string
}

// checkDeploymentUpgradesRule3 verifies Stage 3 Rule 3 requirement constraints for a deployment's upgrades:
// after all upgrades on dep are carried out together, every requirement of an upgraded package holds,
// and every requirement on an upgraded package (from any package dep runs) holds.
func (s *State) checkDeploymentUpgradesRule3(dep *Deployment, upgrades map[PkgKey]EcoVersion) bool {
	if len(upgrades) == 0 {
		return true
	}
	// Effective version of any installed package after upgrades are carried out together.
	effVer := func(pk PkgKey) (EcoVersion, bool) {
		if v, up := upgrades[pk]; up {
			return v, true
		}
		v, ok := dep.Packages[pk]
		return v, ok
	}

	// 1. Every requirement of an upgraded package must hold.
	for pk, newVer := range upgrades {
		relRec := s.Releases[pk][newVer.Canonical]
		if relRec == nil {
			return false
		}
		for _, req := range relRec.Requires {
			targetPK := PkgKey{Ecosystem: pk.Ecosystem, Package: req.Package}
			targetVer, running := effVer(targetPK)
			if !running || !req.Range.Contains(targetVer) {
				return false
			}
		}
	}

	// 2. Every requirement on an upgraded package (from any package dep runs, upgraded or not) must hold.
	for pk := range dep.Packages {
		curVer, _ := effVer(pk)
		relRec := s.Releases[pk][curVer.Canonical]
		if relRec == nil {
			continue
		}
		for _, req := range relRec.Requires {
			targetPK := PkgKey{Ecosystem: pk.Ecosystem, Package: req.Package}
			if newTargetVer, upgraded := upgrades[targetPK]; upgraded {
				if !req.Range.Contains(newTargetVer) {
					return false
				}
			}
		}
	}
	return true
}

func (s *State) applyPlanCreated(p *Plan, verifyRules bool) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in plan_created")
	}
	dayKey := p.Day.String()
	if _, exists := s.Plans[dayKey]; exists {
		return errors.New("plan already exists for day")
	}
	if verifyRules {
		seenDP := make(map[depPkgKey]bool, len(p.Upgrades))
		byDep := make(map[string]map[PkgKey]EcoVersion)
		sharedSlots := make(map[sharedSlotKey]bool)
		slotsUsed := 0
		dow := p.Day.Mod7()
		for _, u := range p.Upgrades {
			eco := u.Ecosystem
			if eco == "" {
				eco = EcoPlain
			}
			dep, ok := s.Deployments[u.DeploymentID]
			if !ok {
				return fmt.Errorf("unknown deployment %q in plan", u.DeploymentID)
			}
			if dep.IsFrozenOn(p.Day) {
				return fmt.Errorf("deployment %q is frozen on day %s", u.DeploymentID, dayKey)
			}
			inWindow := false
			for _, w := range dep.Windows {
				if w == dow {
					inWindow = true
					break
				}
			}
			if !inWindow {
				return fmt.Errorf("deployment %q not in maintenance window on day %s", u.DeploymentID, dayKey)
			}
			pk := PkgKey{Ecosystem: eco, Package: u.Package}
			curVer, installed := dep.Packages[pk]
			if !installed {
				return fmt.Errorf("deployment %q does not run package %s/%s", u.DeploymentID, eco, u.Package)
			}
			targetVer, ok := ParseEcoVersion(eco, u.Version)
			if !ok {
				return errors.New("invalid target version in plan")
			}
			relRec, released := s.Releases[pk][targetVer.Canonical]
			if !released {
				return errors.New("unreleased target version in plan")
			}
			if relRec.Yanked {
				return errors.New("yanked target version in plan")
			}
			if u.Version != relRec.Raw {
				return errors.New("plan target version text does not match originally released text")
			}
			if targetVer.Compare(curVer) <= 0 {
				return errors.New("plan target version must be strictly newer than current version")
			}
			dp := depPkgKey{depID: u.DeploymentID, eco: eco, pkg: u.Package}
			if seenDP[dp] {
				return errors.New("duplicate deployment/ecosystem/package in plan")
			}
			seenDP[dp] = true
			if byDep[u.DeploymentID] == nil {
				byDep[u.DeploymentID] = make(map[PkgKey]EcoVersion)
			}
			byDep[u.DeploymentID][pk] = targetVer

			if eco == EcoPlain {
				slotsUsed++
			} else {
				sk := sharedSlotKey{eco: eco, pkg: u.Package, canon: targetVer.Canonical}
				if !sharedSlots[sk] {
					sharedSlots[sk] = true
					slotsUsed++
				}
			}
		}
		if slotsUsed > p.Slots {
			return errors.New("plan slots used exceed slots")
		}
		for depID, depUps := range byDep {
			if !s.checkDeploymentUpgradesRule3(s.Deployments[depID], depUps) {
				return fmt.Errorf("deployment %q upgrades violate rule 3 requirements", depID)
			}
		}
	}

	upgrades := make([]Upgrade, len(p.Upgrades))
	copy(upgrades, p.Upgrades)
	s.Plans[dayKey] = &Plan{
		Day:      p.Day.Clone(),
		Slots:    p.Slots,
		Upgrades: upgrades,
	}
	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyEvent(ev Event, verifyPlanRules bool) error {
	switch ev.Type {
	case "reset":
		if ev.Reset == nil {
			return errors.New("missing reset payload")
		}
		s.applyReset(ev.Reset)
		s.EpochEvents = []Event{ev}
		s.PrefixMaxDay = []Day{DayZero()}
		return nil
	case "import":
		ns := newEmptyState()
		for i, sub := range ev.Import {
			if sub.Type == "import" {
				return errors.New("nested import not allowed")
			}
			if sub.Type == "reset" && i != 0 {
				return errors.New("reset inside import only allowed at index 0")
			}
			if err := ns.applyEvent(sub, verifyPlanRules); err != nil {
				return err
			}
		}
		if ev.MinAsOfDay != nil {
			ns.MinAsOfDay = ev.MinAsOfDay.Clone()
		}
		if ev.MinKnownDay != nil {
			ns.MinKnownDay = ev.MinKnownDay.Clone()
		}
		*s = *ns
		return nil
	case "token_rotated":
		if ev.TokenRotated == nil {
			return errors.New("missing token_rotated payload")
		}
		if err := s.applyTokenRotated(ev.TokenRotated); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "release_published":
		if ev.ReleasePublished == nil {
			return errors.New("missing release_published payload")
		}
		if err := s.applyReleasePublished(ev.ReleasePublished); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "release_yanked":
		if ev.ReleaseYanked == nil {
			return errors.New("missing release_yanked payload")
		}
		if err := s.applyReleaseYanked(ev.ReleaseYanked); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "freeze_created":
		if ev.FreezeCreated == nil {
			return errors.New("missing freeze_created payload")
		}
		if err := s.applyFreezeCreated(ev.FreezeCreated); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "advisory_published":
		if ev.AdvisoryPublished == nil {
			return errors.New("missing advisory_published payload")
		}
		if err := s.applyAdvisoryPublished(ev.AdvisoryPublished); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "advisory_amended":
		if ev.AdvisoryAmended == nil {
			return errors.New("missing advisory_amended payload")
		}
		if err := s.applyAdvisoryAmended(ev.AdvisoryAmended); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "advisory_withdrawn":
		if ev.AdvisoryWithdrawn == nil {
			return errors.New("missing advisory_withdrawn payload")
		}
		if err := s.applyAdvisoryWithdrawn(ev.AdvisoryWithdrawn); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "advisory_exploited":
		if ev.AdvisoryExploited == nil {
			return errors.New("missing advisory_exploited payload")
		}
		if err := s.applyAdvisoryExploited(ev.AdvisoryExploited); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "acceptance_created":
		if ev.AcceptanceCreated == nil {
			return errors.New("missing acceptance_created payload")
		}
		if err := s.applyAcceptanceCreated(ev.AcceptanceCreated); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "scan_reported":
		if ev.ScanReported == nil {
			return errors.New("missing scan_reported payload")
		}
		isLate := ev.ScanReported.Day.Cmp(s.HighestAcceptedDay) < 0
		if err := s.applyScanReported(ev.ScanReported); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		if isLate {
			s.recomputeDeploymentTimeline(ev.ScanReported.DeploymentID)
		}
		return nil
	case "deployment_changed":
		if ev.DeploymentChanged == nil {
			return errors.New("missing deployment_changed payload")
		}
		if err := s.applyDeploymentChanged(ev.DeploymentChanged); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "plan_created":
		if ev.PlanCreated == nil {
			return errors.New("missing plan_created payload")
		}
		if err := s.applyPlanCreated(ev.PlanCreated, verifyPlanRules); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	case "idempotency_recorded":
		if ev.Idempotency == nil {
			return errors.New("missing idempotency payload")
		}
		s.recordIdempotency(ev.Idempotency)
		s.appendEpochEvent(ev)
		return nil
	default:
		return fmt.Errorf("unknown event type %q", ev.Type)
	}
}

// computeViaForDepEco returns for every installed package Y in (dep, eco) the sorted, deduplicated
// list of top-level packages in (dep, eco) from which Y is reachable via requirement edges.
func (s *State) computeViaForDepEco(dep *Deployment, eco string) map[string][]string {
	installed := make(map[string]bool)
	for pk := range dep.Packages {
		if pk.Ecosystem == eco {
			installed[pk.Package] = true
		}
	}
	if len(installed) == 0 {
		return nil
	}

	adj := make(map[string][]string, len(installed))
	inDeg := make(map[string]int, len(installed))
	for pkg := range installed {
		pk := PkgKey{Ecosystem: eco, Package: pkg}
		ver := dep.Packages[pk]
		relRec := s.Releases[pk][ver.Canonical]
		if relRec == nil {
			continue
		}
		for _, req := range relRec.Requires {
			if installed[req.Package] {
				adj[pkg] = append(adj[pkg], req.Package)
				inDeg[req.Package]++
			}
		}
	}

	topLevel := make([]string, 0)
	for pkg := range installed {
		if inDeg[pkg] == 0 {
			topLevel = append(topLevel, pkg)
		}
	}
	sort.Strings(topLevel)

	via := make(map[string][]string, len(installed))
	for pkg := range installed {
		via[pkg] = make([]string, 0)
	}

	// BFS from each sorted top-level package; visited prevents cycles and guarantees sorted deduplicated via slices.
	for _, root := range topLevel {
		visited := map[string]bool{root: true}
		queue := []string{root}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			via[cur] = append(via[cur], root)
			for _, nxt := range adj[cur] {
				if !visited[nxt] {
					visited[nxt] = true
					queue = append(queue, nxt)
				}
			}
		}
	}
	return via
}

// View helpers

func (s *State) deploymentView(dep *Deployment) DeploymentView {
	win := make([]int, len(dep.Windows))
	copy(win, dep.Windows)

	pkgs := make([]InstalledPackage, 0, len(dep.Packages))
	for pk, ver := range dep.Packages {
		pkgs = append(pkgs, InstalledPackage{
			Ecosystem: pk.Ecosystem,
			Package:   pk.Package,
			Version:   ver.Raw,
		})
	}
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Ecosystem != pkgs[j].Ecosystem {
			return pkgs[i].Ecosystem < pkgs[j].Ecosystem
		}
		return pkgs[i].Package < pkgs[j].Package
	})

	var lastScan *Day
	if dep.LastScanDay != nil {
		lastScan = dep.LastScanDay.Ptr()
	}

	return DeploymentView{
		DeploymentID: dep.DeploymentID,
		TeamID:       dep.TeamID,
		Criticality:  dep.Criticality,
		Windows:      win,
		Packages:     pkgs,
		LastScanDay:  lastScan,
	}
}

func (s *State) stage1DeploymentView(dep *Deployment) Stage1DeploymentView {
	win := make([]int, len(dep.Windows))
	copy(win, dep.Windows)

	pkgs := make([]Stage1InstalledPackage, 0, len(dep.Packages))
	for pk, ver := range dep.Packages {
		pkgs = append(pkgs, Stage1InstalledPackage{
			Package: pk.Package,
			Version: ver.Raw,
		})
	}
	sort.Slice(pkgs, func(i, j int) bool {
		return pkgs[i].Package < pkgs[j].Package
	})

	var lastScan *Day
	if dep.LastScanDay != nil {
		lastScan = dep.LastScanDay.Ptr()
	}

	return Stage1DeploymentView{
		DeploymentID: dep.DeploymentID,
		TeamID:       dep.TeamID,
		Criticality:  dep.Criticality,
		Windows:      win,
		Packages:     pkgs,
		LastScanDay:  lastScan,
	}
}

func (s *State) advisoryView(adv *Advisory) AdvisoryView {
	ranges := make([]Range, len(adv.Ranges))
	for i, r := range adv.Ranges {
		ranges[i] = r.Clone()
	}
	var expDay, amendDay, withdrawDay *Day
	if adv.ExploitedDay != nil {
		expDay = adv.ExploitedDay.Ptr()
	}
	if adv.AmendedDay != nil {
		amendDay = adv.AmendedDay.Ptr()
	}
	if adv.WithdrawnDay != nil {
		withdrawDay = adv.WithdrawnDay.Ptr()
	}
	return AdvisoryView{
		AdvisoryID:   adv.AdvisoryID,
		Ecosystem:    adv.Ecosystem,
		Package:      adv.Package,
		Ranges:       ranges,
		Severity:     adv.Severity,
		Likelihood:   adv.Likelihood,
		PublishedDay: adv.PublishedDay.Clone(),
		ExploitedDay: expDay,
		AmendedDay:   amendDay,
		WithdrawnDay: withdrawDay,
	}
}

func (s *State) stage23AdvisoryView(adv *Advisory) Stage23AdvisoryView {
	ranges := make([]Range, len(adv.Ranges))
	for i, r := range adv.Ranges {
		ranges[i] = r.Clone()
	}
	var expDay *Day
	if adv.ExploitedDay != nil {
		expDay = adv.ExploitedDay.Ptr()
	}
	return Stage23AdvisoryView{
		AdvisoryID:   adv.AdvisoryID,
		Ecosystem:    adv.Ecosystem,
		Package:      adv.Package,
		Ranges:       ranges,
		Severity:     adv.Severity,
		Likelihood:   adv.Likelihood,
		PublishedDay: adv.PublishedDay.Clone(),
		ExploitedDay: expDay,
	}
}

func (s *State) stage1AdvisoryView(adv *Advisory) Stage1AdvisoryView {
	ranges := make([]Range, len(adv.Ranges))
	for i, r := range adv.Ranges {
		ranges[i] = r.Clone()
	}
	var expDay *Day
	if adv.ExploitedDay != nil {
		expDay = adv.ExploitedDay.Ptr()
	}
	return Stage1AdvisoryView{
		AdvisoryID:   adv.AdvisoryID,
		Package:      adv.Package,
		Ranges:       ranges,
		Severity:     adv.Severity,
		Likelihood:   adv.Likelihood,
		PublishedDay: adv.PublishedDay.Clone(),
		ExploitedDay: expDay,
	}
}

func (s *State) exposureFixBy(exp *Exposure) Day {
	adv := s.Advisories[exp.AdvisoryID]
	return exp.OpenedDay.AddInt64(slaDays(adv.Severity))
}

func (s *State) acceptedUntilOnDay(depID, advID string, d Day) *Day {
	var best *Day
	for _, acc := range s.Acceptances[ExposureKey{DeploymentID: depID, AdvisoryID: advID}] {
		if d.Cmp(acc.From) >= 0 && d.Cmp(acc.Until) <= 0 {
			if best == nil || acc.Until.Cmp(*best) > 0 {
				best = acc.Until.Ptr()
			}
		}
	}
	return best
}

func (s *State) exposureWeightOnDay(exp *Exposure, d Day) int64 {
	if s.acceptedUntilOnDay(exp.DeploymentID, exp.AdvisoryID, d) != nil {
		return 0
	}
	dep := s.Deployments[exp.DeploymentID]
	adv := s.Advisories[exp.AdvisoryID]
	fixBy := s.exposureFixBy(exp)
	w := int64(dep.Criticality) * int64(adv.Severity)
	if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(d) <= 0 {
		w *= 10
	}
	if d.Cmp(fixBy) > 0 {
		w *= 5
	}
	return w
}

func (s *State) computeSummaryOnDay(d Day) SummaryView {
	var res SummaryView
	res.Day = d.Clone()
	for _, exp := range s.Exposures {
		adv := s.Advisories[exp.AdvisoryID]
		res.OpenExposures++
		accUntil := s.acceptedUntilOnDay(exp.DeploymentID, exp.AdvisoryID, d)
		fixBy := s.exposureFixBy(exp)
		if accUntil == nil && d.Cmp(fixBy) > 0 {
			res.Overdue++
		}
		if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(d) <= 0 {
			res.ExploitedOpen++
		}
		if accUntil == nil {
			res.Risk += s.exposureWeightOnDay(exp, d)
		}
	}
	return res
}

func (s *State) computeSummary() SummaryView {
	return s.computeSummaryOnDay(s.HighestAcceptedDay)
}

func eventAcceptedDay(ev Event) (Day, bool) {
	switch ev.Type {
	case "token_rotated":
		if ev.TokenRotated != nil {
			return ev.TokenRotated.Day, true
		}
	case "release_published":
		if ev.ReleasePublished != nil {
			return ev.ReleasePublished.Day, true
		}
	case "release_yanked":
		if ev.ReleaseYanked != nil {
			return ev.ReleaseYanked.Day, true
		}
	case "freeze_created":
		if ev.FreezeCreated != nil {
			return ev.FreezeCreated.Day, true
		}
	case "advisory_published":
		if ev.AdvisoryPublished != nil {
			return ev.AdvisoryPublished.Day, true
		}
	case "advisory_amended":
		if ev.AdvisoryAmended != nil {
			return ev.AdvisoryAmended.Day, true
		}
	case "advisory_withdrawn":
		if ev.AdvisoryWithdrawn != nil {
			return ev.AdvisoryWithdrawn.Day, true
		}
	case "advisory_exploited":
		if ev.AdvisoryExploited != nil {
			return ev.AdvisoryExploited.Day, true
		}
	case "acceptance_created":
		if ev.AcceptanceCreated != nil {
			return ev.AcceptanceCreated.From, true
		}
	case "scan_reported":
		if ev.ScanReported != nil {
			return ev.ScanReported.Day, true
		}
	case "deployment_changed":
		if ev.DeploymentChanged != nil {
			return ev.DeploymentChanged.Day, true
		}
	case "plan_created":
		if ev.PlanCreated != nil {
			return ev.PlanCreated.Day, true
		}
	}
	return Day{}, false
}

type histCacheKey struct {
	prefixLen int
	asOfDay   string
}

const maxHistCacheEntries = 512

// Store manages thread-safe access to State, prefix-cached (as_of, known) history, and crash-safe persistence.
type Store struct {
	mu          sync.RWMutex
	logPath     string
	logFile     *os.File
	state       *State
	prefixMu    sync.Mutex
	prefixCache map[histCacheKey]*State
}

func OpenStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	logPath := filepath.Join(dataDir, "events.jsonl")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open event log: %w", err)
	}

	st, validOffset, needsTruncate, err := replayLogFile(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("replay event log: %w", err)
	}
	if needsTruncate {
		if err := f.Truncate(validOffset); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("trim incomplete tail: %w", err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("sync after trim: %w", err)
		}
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("seek event log end: %w", err)
	}

	return &Store{
		logPath:     logPath,
		logFile:     f,
		state:       st,
		prefixCache: make(map[histCacheKey]*State),
	}, nil
}

func (st *Store) Close() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.logFile != nil {
		err := st.logFile.Close()
		st.logFile = nil
		return err
	}
	return nil
}

func (st *Store) clearPrefixCacheLocked() {
	st.prefixMu.Lock()
	st.prefixCache = make(map[histCacheKey]*State)
	st.prefixMu.Unlock()
}

// stateAsOfKnownLocked returns the state at end of day asOf as known at end of day known.
// Caller must hold st.mu.RLock().
func (st *Store) stateAsOfKnownLocked(asOf Day, known Day) *State {
	if asOf.Equal(st.state.HighestAcceptedDay) && known.Equal(st.state.HighestAcceptedDay) {
		return st.state
	}
	events := st.state.EpochEvents
	prefixMax := st.state.PrefixMaxDay
	// O(log N) binary search for first accepted event with day > known.
	k := sort.Search(len(prefixMax), func(i int) bool {
		return prefixMax[i].Cmp(known) > 0
	})

	ck := histCacheKey{prefixLen: k, asOfDay: asOf.String()}
	st.prefixMu.Lock()
	if cached, ok := st.prefixCache[ck]; ok {
		st.prefixMu.Unlock()
		return cached
	}
	st.prefixMu.Unlock()

	ns := newEmptyState()
	if k == 0 {
		return ns
	}
	if events[0].Type == "reset" && events[0].Reset != nil {
		ns.applyReset(events[0].Reset)
	}

	// Pass 1: load all releases published in events[:k] so late scans referencing releases
	// published between scan.day and known replay cleanly and compute via accurately.
	for i := 1; i < k; i++ {
		ev := events[i]
		if ev.Type == "release_published" && ev.ReleasePublished != nil {
			p := ev.ReleasePublished
			eco := p.Ecosystem
			if eco == "" {
				eco = EcoPlain
			}
			ver, ok := ParseEcoVersion(eco, p.Version)
			if !ok {
				continue
			}
			pk := PkgKey{Ecosystem: eco, Package: p.Package}
			if ns.Releases[pk] == nil {
				ns.Releases[pk] = make(map[string]*ReleaseRecord)
			}
			reqs := make([]ReleaseRequirement, len(p.Requires))
			for j, rr := range p.Requires {
				c := rr.Range.Clone()
				if c.Introduced != nil {
					if v, ok := ParseEcoVersion(eco, *c.Introduced); ok {
						c.introVer = &v
					}
				}
				if c.Fixed != nil {
					if v, ok := ParseEcoVersion(eco, *c.Fixed); ok {
						c.fixedVer = &v
					}
				}
				reqs[j] = ReleaseRequirement{Package: rr.Package, Range: c}
			}
			ns.Releases[pk][ver.Canonical] = &ReleaseRecord{
				Ecosystem: eco,
				Package:   p.Package,
				Version:   ver,
				Raw:       p.Version,
				Day:       p.Day.Clone(),
				Requires:  reqs,
			}
		}
	}

	// Pass 2: collect state-mutating events in events[:k] with day <= asOf, stably sorted by (day, arrival_seq).
	type replayItem struct {
		day Day
		seq int
		ev  Event
	}
	items := make([]replayItem, 0, k)
	for i := 1; i < k; i++ {
		ev := events[i]
		switch ev.Type {
		case "advisory_published", "advisory_amended", "advisory_withdrawn",
			"scan_reported", "deployment_changed", "acceptance_created":
			if d, ok := eventAcceptedDay(ev); ok && d.Cmp(asOf) <= 0 {
				items = append(items, replayItem{day: d, seq: i, ev: ev})
			}
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if c := items[i].day.Cmp(items[j].day); c != 0 {
			return c < 0
		}
		return items[i].seq < items[j].seq
	})
	for _, it := range items {
		_ = ns.applyEvent(it.ev, false)
	}

	// Pass 3: apply exploited_day from all advisory_exploited in events[:k] onto advisories present at asOf
	// (so retroactive `since <= asOf` applies when known >= flag.day, and stays false when known < flag.day).
	for i := 1; i < k; i++ {
		ev := events[i]
		if ev.Type == "advisory_exploited" && ev.AdvisoryExploited != nil {
			p := ev.AdvisoryExploited
			if adv, ok := ns.Advisories[p.AdvisoryID]; ok {
				effDay := p.Day
				if p.Since != nil {
					effDay = *p.Since
				}
				adv.ExploitedDay = effDay.Ptr()
			}
		}
	}

	st.prefixMu.Lock()
	if len(st.prefixCache) >= maxHistCacheEntries {
		st.prefixCache = make(map[histCacheKey]*State)
	}
	st.prefixCache[ck] = ns
	st.prefixMu.Unlock()
	return ns
}

// stateAsOfLocked returns the state at end of day asOf as known now (highest_accepted_day).
func (st *Store) stateAsOfLocked(asOf Day) *State {
	return st.stateAsOfKnownLocked(asOf, st.state.HighestAcceptedDay)
}

func replayLogFile(f *os.File) (*State, int64, bool, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, 0, false, err
	}
	reader := bufio.NewReaderSize(f, 256*1024)
	var events []Event
	var offset int64
	needsTruncate := false

	for {
		line, err := reader.ReadBytes('\n')
		if err == io.EOF {
			if len(line) > 0 {
				needsTruncate = true
			}
			break
		}
		if err != nil {
			return nil, 0, false, err
		}
		offset += int64(len(line))
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(trimmed, &ev); err != nil {
			return nil, 0, false, fmt.Errorf("corrupt event line at offset %d: %w", offset, err)
		}
		events = append(events, ev)
	}

	startIdx := 0
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Type == "reset" || events[i].Type == "import" {
			startIdx = i
			break
		}
	}

	state := newEmptyState()
	for i := startIdx; i < len(events); i++ {
		if err := state.applyEvent(events[i], false); err != nil {
			return nil, 0, false, fmt.Errorf("replay event %d (%s): %w", i, events[i].Type, err)
		}
	}
	return state, offset, needsTruncate, nil
}

func (st *Store) appendEventLocked(ev Event) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := st.logFile.Write(b); err != nil {
		return err
	}
	return st.logFile.Sync()
}

// Strict validation of imported JSON documents (exposure-stage-1-v1 .. exposure-stage-4-v1).

func parseAndValidateImport(v *jval) ([]Event, *State, error) {
	if v == nil || v.kind != jObject {
		return nil, nil, errors.New("import document must be a JSON object")
	}
	schema, err := requireString(v.obj, "schema")
	if err != nil {
		return nil, nil, err
	}

	var docStage int
	var hasMinAsOf bool
	var declaredMinAsOf Day
	var hasMinKnown bool
	var declaredMinKnown Day

	switch schema {
	case ExportSchemaStage1:
		docStage = 1
		if _, err := requireObject(v, map[string]bool{"schema": true, "events": true}); err != nil {
			return nil, nil, err
		}
	case ExportSchemaStage2:
		docStage = 2
		if _, err := requireObject(v, map[string]bool{"schema": true, "events": true}); err != nil {
			return nil, nil, err
		}
	case ExportSchemaStage3:
		docStage = 3
		obj, err := requireObject(v, map[string]bool{"schema": true, "min_as_of_day": true, "events": true})
		if err != nil {
			return nil, nil, err
		}
		declaredMinAsOf, err = requireDay(obj, "min_as_of_day")
		if err != nil {
			return nil, nil, err
		}
		hasMinAsOf = true
	case ExportSchemaStage4:
		docStage = 4
		obj, err := requireObject(v, map[string]bool{"schema": true, "min_as_of_day": true, "min_known_day": true, "events": true})
		if err != nil {
			return nil, nil, err
		}
		declaredMinAsOf, err = requireDay(obj, "min_as_of_day")
		if err != nil {
			return nil, nil, err
		}
		declaredMinKnown, err = requireDay(obj, "min_known_day")
		if err != nil {
			return nil, nil, err
		}
		hasMinAsOf = true
		hasMinKnown = true
	default:
		return nil, nil, errors.New("unsupported export schema")
	}

	rawEvents, err := requireArray(v.obj, "events")
	if err != nil {
		return nil, nil, err
	}

	events := make([]Event, 0, len(rawEvents))
	sim := newEmptyState()
	// Track monotonic origin stage order across non-reset events: 1 -> 2 -> 3 -> 4 (native Stage 4 stored as OriginStage=0).
	maxEffStage := 0
	prefixS12HighestDay := DayZero()
	prefixS123HighestDay := DayZero()

	for i, re := range rawEvents {
		ev, err := parseImportEvent(re, docStage)
		if err != nil {
			return nil, nil, fmt.Errorf("event[%d]: %w", i, err)
		}
		if ev.Type == "reset" {
			if i != 0 {
				return nil, nil, errors.New("reset event only allowed at index 0")
			}
			if ev.OriginStage != 0 {
				return nil, nil, errors.New("reset event cannot set origin_stage")
			}
		} else {
			if i == 0 {
				return nil, nil, errors.New("non-empty import must begin with reset event")
			}
			var effStage int
			switch docStage {
			case 1:
				ev.OriginStage = 1
				effStage = 1
			case 2:
				if ev.OriginStage == 1 {
					effStage = 1
				} else if ev.OriginStage == 0 {
					ev.OriginStage = 2
					effStage = 2
				} else {
					return nil, nil, errors.New("invalid origin_stage in stage 2 document")
				}
			case 3:
				switch ev.OriginStage {
				case 1:
					effStage = 1
				case 2:
					effStage = 2
				case 0:
					ev.OriginStage = 3
					effStage = 3
				default:
					return nil, nil, errors.New("invalid origin_stage in stage 3 document")
				}
			case 4:
				switch ev.OriginStage {
				case 1:
					effStage = 1
				case 2:
					effStage = 2
				case 3:
					effStage = 3
				case 0:
					effStage = 4
				default:
					return nil, nil, errors.New("invalid origin_stage in stage 4 document")
				}
			}
			if effStage < maxEffStage {
				return nil, nil, fmt.Errorf("event[%d]: origin_stage %d cannot follow stage %d event", i, effStage, maxEffStage)
			}
			if effStage == 4 && maxEffStage < 4 {
				// Enforce imported Stage 1/2/3 min_known_day / min_scan_day before replaying Stage 4 events.
				sim.MinKnownDay = prefixS123HighestDay.Clone()
			}
			maxEffStage = effStage

			// Stages 1..3 did not allow late scans (day < HighestAcceptedDay).
			if effStage <= 3 && ev.Type == "scan_reported" && ev.ScanReported != nil {
				if ev.ScanReported.Day.Cmp(sim.HighestAcceptedDay) < 0 {
					return nil, nil, fmt.Errorf("event[%d]: late scan not allowed in stage %d", i, effStage)
				}
			}

			if err := validateImportedEventIdempotency(sim, ev, effStage); err != nil {
				return nil, nil, fmt.Errorf("event[%d] idempotency: %w", i, err)
			}
		}

		if err := sim.applyEvent(ev, true); err != nil {
			return nil, nil, fmt.Errorf("event[%d] replay: %w", i, err)
		}
		if ev.Type != "reset" {
			if ev.OriginStage == 1 || ev.OriginStage == 2 {
				prefixS12HighestDay = sim.HighestAcceptedDay.Clone()
			}
			if ev.OriginStage == 1 || ev.OriginStage == 2 || ev.OriginStage == 3 {
				prefixS123HighestDay = sim.HighestAcceptedDay.Clone()
			}
		}
		events = append(events, ev)
	}

	if hasMinAsOf {
		if !declaredMinAsOf.Equal(prefixS12HighestDay) {
			return nil, nil, fmt.Errorf("min_as_of_day %s does not match expected %s", declaredMinAsOf, prefixS12HighestDay)
		}
		sim.MinAsOfDay = declaredMinAsOf.Clone()
	} else {
		// Upgrade from Stage 1 or Stage 2: as_of must be at least the imported highest accepted day.
		sim.MinAsOfDay = sim.HighestAcceptedDay.Clone()
	}

	if hasMinKnown {
		if !declaredMinKnown.Equal(prefixS123HighestDay) {
			return nil, nil, fmt.Errorf("min_known_day %s does not match expected %s", declaredMinKnown, prefixS123HighestDay)
		}
		sim.MinKnownDay = declaredMinKnown.Clone()
	} else {
		// Upgrade from Stage 1, 2, or 3: known and scans must be at least the imported highest accepted day.
		sim.MinKnownDay = sim.HighestAcceptedDay.Clone()
	}

	return events, sim, nil
}

func canonicalizeJSONBytes(b []byte) (string, error) {
	jv, err := parseStrictJSON(b)
	if err != nil {
		return "", err
	}
	return jv.canonical(), nil
}

func rangesEqual(a, b []Range) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !rangeEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

func rangeEqual(a, b Range) bool {
	if (a.Introduced == nil) != (b.Introduced == nil) {
		return false
	}
	if a.Introduced != nil && *a.Introduced != *b.Introduced {
		return false
	}
	if (a.Fixed == nil) != (b.Fixed == nil) {
		return false
	}
	if a.Fixed != nil && *a.Fixed != *b.Fixed {
		return false
	}
	return true
}

func reqsEqual(a, b []ReleaseRequirement) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Package != b[i].Package || !rangeEqual(a[i].Range, b[i].Range) {
			return false
		}
	}
	return true
}

func intsEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func validateImportedEventIdempotency(sim *State, ev Event, effStage int) error {
	rec := ev.Idempotency
	if rec == nil {
		return errors.New("missing idempotency record")
	}
	if _, exists := sim.Idempotency[IdempotencyKey{CallerID: rec.CallerID, Key: rec.Key}]; exists {
		return fmt.Errorf("duplicate idempotency key %q for caller %q", rec.Key, rec.CallerID)
	}

	bodyVal, err := parseStrictJSON([]byte(rec.CanonicalBody))
	if err != nil || bodyVal.kind != jObject {
		return errors.New("invalid canonical_body")
	}
	if bodyVal.canonical() != rec.CanonicalBody {
		return errors.New("canonical_body is not canonical JSON")
	}
	respVal, err := parseStrictJSON(rec.ResponseJSON)
	if err != nil || respVal.kind != jObject {
		return errors.New("invalid response_json")
	}
	gotRespCanon := respVal.canonical()

	checkResp := func(expectedObj any) error {
		b, err := json.Marshal(expectedObj)
		if err != nil {
			return err
		}
		wantCanon, err := canonicalizeJSONBytes(b)
		if err != nil {
			return err
		}
		if gotRespCanon != wantCanon {
			return errors.New("response_json does not match event state")
		}
		rec.ResponseJSON = json.RawMessage(b)
		return nil
	}

	allowEco := effStage >= 2
	allowReqs := effStage >= 3

	switch ev.Type {
	case "token_rotated":
		p := ev.TokenRotated
		if rec.CallerID != "ops" || rec.Path != "/tokens" || rec.Status != http.StatusOK {
			return errors.New("inconsistent token_rotated idempotency metadata")
		}
		req, err := parseTokenRequest(bodyVal)
		if err != nil || req.Role != p.Role || req.TeamID != p.TeamID || req.Token != p.Token || !req.Day.Equal(p.Day) {
			return errors.New("token_rotated canonical_body mismatch")
		}
		type tokenResp struct {
			Role   string `json:"role,omitempty"`
			TeamID string `json:"team_id,omitempty"`
			Day    Day    `json:"day"`
		}
		return checkResp(struct {
			Token tokenResp `json:"token"`
		}{
			Token: tokenResp{Role: p.Role, TeamID: p.TeamID, Day: p.Day},
		})

	case "release_published":
		p := ev.ReleasePublished
		if effStage == 1 && p.Ecosystem != EcoPlain {
			return errors.New("stage 1 release must be plain ecosystem")
		}
		if effStage < 3 && len(p.Requires) != 0 {
			return errors.New("stage 1/2 release cannot have requires")
		}
		if rec.CallerID != "feed" || rec.Path != "/releases" || rec.Status != http.StatusCreated {
			return errors.New("inconsistent release_published idempotency metadata")
		}
		req, err := parseReleaseRequest(bodyVal, allowEco, allowReqs)
		if err != nil || req.Ecosystem != p.Ecosystem || req.Package != p.Package ||
			req.Version.Raw != p.Version || !req.Day.Equal(p.Day) || !reqsEqual(req.Requires, p.Requires) {
			return errors.New("release_published canonical_body mismatch")
		}
		if effStage == 1 {
			return checkResp(struct {
				Release Stage1ReleasePayload `json:"release"`
			}{
				Release: Stage1ReleasePayload{Package: p.Package, Version: p.Version, Day: p.Day},
			})
		}
		if effStage == 2 {
			return checkResp(struct {
				Release Stage2ReleasePayload `json:"release"`
			}{
				Release: Stage2ReleasePayload{Ecosystem: p.Ecosystem, Package: p.Package, Version: p.Version, Day: p.Day},
			})
		}
		return checkResp(struct {
			Release *ReleasePayload `json:"release"`
		}{Release: p})

	case "release_yanked":
		if effStage == 1 {
			return errors.New("release_yanked not valid in stage 1")
		}
		p := ev.ReleaseYanked
		if rec.CallerID != "feed" || rec.Path != "/yanks" || rec.Status != http.StatusOK {
			return errors.New("inconsistent release_yanked idempotency metadata")
		}
		req, err := parseYankRequest(bodyVal)
		if err != nil || req.Ecosystem != p.Ecosystem || req.Package != p.Package || !req.Day.Equal(p.Day) {
			return errors.New("release_yanked canonical_body mismatch")
		}
		pk := PkgKey{Ecosystem: req.Ecosystem, Package: req.Package}
		relRec, ok := sim.Releases[pk][req.Version.Canonical]
		if !ok || relRec.Yanked || relRec.Raw != p.Version {
			return errors.New("release_yanked version does not match unyanked release")
		}
		return checkResp(struct {
			Yank YankView `json:"yank"`
		}{
			Yank: YankView{Ecosystem: p.Ecosystem, Package: p.Package, Version: relRec.Raw, Day: p.Day},
		})

	case "freeze_created":
		if effStage == 1 {
			return errors.New("freeze_created not valid in stage 1")
		}
		p := ev.FreezeCreated
		dep, ok := sim.Deployments[p.DeploymentID]
		if !ok {
			return errors.New("freeze_created references unknown deployment")
		}
		if rec.CallerID != "ops" && rec.CallerID != "team:"+dep.TeamID {
			return errors.New("inconsistent freeze_created caller_id")
		}
		if rec.Path != "/freezes" || rec.Status != http.StatusCreated {
			return errors.New("inconsistent freeze_created idempotency metadata")
		}
		req, err := parseFreezeRequest(bodyVal)
		if err != nil || req.DeploymentID != p.DeploymentID || !req.From.Equal(p.From) || !req.Until.Equal(p.Until) || !req.Day.Equal(p.Day) {
			return errors.New("freeze_created canonical_body mismatch")
		}
		return checkResp(struct {
			Freeze Freeze `json:"freeze"`
		}{
			Freeze: Freeze{DeploymentID: p.DeploymentID, From: p.From, Until: p.Until, Day: p.Day},
		})

	case "advisory_published":
		p := ev.AdvisoryPublished
		if effStage == 1 && p.Ecosystem != EcoPlain {
			return errors.New("stage 1 advisory must be plain ecosystem")
		}
		if rec.CallerID != "feed" || rec.Path != "/advisories" || rec.Status != http.StatusCreated {
			return errors.New("inconsistent advisory_published idempotency metadata")
		}
		req, err := parseAdvisoryRequest(bodyVal, allowEco)
		if err != nil || req.AdvisoryID != p.AdvisoryID || req.Ecosystem != p.Ecosystem || req.Package != p.Package ||
			!rangesEqual(req.Ranges, p.Ranges) || req.Severity != p.Severity ||
			req.Likelihood != p.Likelihood || !req.Day.Equal(p.Day) {
			return errors.New("advisory_published canonical_body mismatch")
		}
		if effStage == 1 {
			return checkResp(struct {
				Advisory Stage1AdvisoryView `json:"advisory"`
			}{
				Advisory: Stage1AdvisoryView{
					AdvisoryID:   p.AdvisoryID,
					Package:      p.Package,
					Ranges:       p.Ranges,
					Severity:     p.Severity,
					Likelihood:   p.Likelihood,
					PublishedDay: p.Day,
					ExploitedDay: nil,
				},
			})
		}
		if effStage == 2 || effStage == 3 {
			return checkResp(struct {
				Advisory Stage23AdvisoryView `json:"advisory"`
			}{
				Advisory: Stage23AdvisoryView{
					AdvisoryID:   p.AdvisoryID,
					Ecosystem:    p.Ecosystem,
					Package:      p.Package,
					Ranges:       p.Ranges,
					Severity:     p.Severity,
					Likelihood:   p.Likelihood,
					PublishedDay: p.Day,
					ExploitedDay: nil,
				},
			})
		}
		return checkResp(struct {
			Advisory AdvisoryView `json:"advisory"`
		}{
			Advisory: AdvisoryView{
				AdvisoryID:   p.AdvisoryID,
				Ecosystem:    p.Ecosystem,
				Package:      p.Package,
				Ranges:       p.Ranges,
				Severity:     p.Severity,
				Likelihood:   p.Likelihood,
				PublishedDay: p.Day,
				ExploitedDay: nil,
			},
		})

	case "advisory_amended":
		if effStage < 4 {
			return errors.New("advisory_amended not valid before stage 4")
		}
		p := ev.AdvisoryAmended
		if rec.CallerID != "feed" || rec.Path != "/advisories/"+p.AdvisoryID+"/amendments" || rec.Status != http.StatusOK {
			return errors.New("inconsistent advisory_amended idempotency metadata")
		}
		adv, ok := sim.Advisories[p.AdvisoryID]
		if !ok {
			return errors.New("advisory_amended references unknown advisory")
		}
		if adv.WithdrawnDay != nil {
			return errors.New("advisory_amended references withdrawn advisory")
		}
		req, err := parseAmendmentRequest(bodyVal, adv.Ecosystem)
		if err != nil || !req.Day.Equal(p.Day) {
			return errors.New("advisory_amended canonical_body mismatch")
		}
		if (len(req.Ranges) == 0) != (len(p.Ranges) == 0) || !rangesEqual(req.Ranges, p.Ranges) {
			return errors.New("advisory_amended ranges mismatch")
		}
		if (req.Severity == nil) != (p.Severity == nil) || (req.Severity != nil && *req.Severity != *p.Severity) {
			return errors.New("advisory_amended severity mismatch")
		}
		view := sim.advisoryView(adv)
		if len(req.Ranges) > 0 {
			rngs := make([]Range, len(req.Ranges))
			for i, rr := range req.Ranges {
				rngs[i] = rr.Clone()
			}
			view.Ranges = rngs
		}
		if req.Severity != nil {
			view.Severity = *req.Severity
		}
		view.AmendedDay = p.Day.Ptr()
		return checkResp(struct {
			Advisory AdvisoryView `json:"advisory"`
		}{Advisory: view})

	case "advisory_withdrawn":
		if effStage < 4 {
			return errors.New("advisory_withdrawn not valid before stage 4")
		}
		p := ev.AdvisoryWithdrawn
		if rec.CallerID != "feed" || rec.Path != "/advisories/"+p.AdvisoryID+"/withdrawal" || rec.Status != http.StatusOK {
			return errors.New("inconsistent advisory_withdrawn idempotency metadata")
		}
		adv, ok := sim.Advisories[p.AdvisoryID]
		if !ok {
			return errors.New("advisory_withdrawn references unknown advisory")
		}
		if adv.WithdrawnDay != nil {
			return errors.New("advisory_withdrawn references already withdrawn advisory")
		}
		req, err := parseWithdrawalRequest(bodyVal)
		if err != nil || !req.Day.Equal(p.Day) {
			return errors.New("advisory_withdrawn canonical_body mismatch")
		}
		view := sim.advisoryView(adv)
		view.WithdrawnDay = p.Day.Ptr()
		return checkResp(struct {
			Advisory AdvisoryView `json:"advisory"`
		}{Advisory: view})

	case "advisory_exploited":
		p := ev.AdvisoryExploited
		if rec.CallerID != "feed" || rec.Path != "/advisories/"+p.AdvisoryID+"/exploited" || rec.Status != http.StatusOK {
			return errors.New("inconsistent advisory_exploited idempotency metadata")
		}
		req, err := parseExploitedRequest(bodyVal, effStage >= 4)
		if err != nil || !req.Day.Equal(p.Day) {
			return errors.New("advisory_exploited canonical_body mismatch")
		}
		if (req.Since == nil) != (p.Since == nil) || (req.Since != nil && !req.Since.Equal(*p.Since)) {
			return errors.New("advisory_exploited since mismatch")
		}
		adv, ok := sim.Advisories[p.AdvisoryID]
		if !ok {
			return errors.New("advisory_exploited references unknown advisory")
		}
		effDay := p.Day
		if p.Since != nil {
			effDay = *p.Since
		}
		if effStage == 1 {
			view := sim.stage1AdvisoryView(adv)
			view.ExploitedDay = effDay.Ptr()
			return checkResp(struct {
				Advisory Stage1AdvisoryView `json:"advisory"`
			}{Advisory: view})
		}
		if effStage == 2 || effStage == 3 {
			view := sim.stage23AdvisoryView(adv)
			view.ExploitedDay = effDay.Ptr()
			return checkResp(struct {
				Advisory Stage23AdvisoryView `json:"advisory"`
			}{Advisory: view})
		}
		view := sim.advisoryView(adv)
		view.ExploitedDay = effDay.Ptr()
		return checkResp(struct {
			Advisory AdvisoryView `json:"advisory"`
		}{Advisory: view})

	case "acceptance_created":
		if effStage < 4 {
			return errors.New("acceptance_created not valid before stage 4")
		}
		p := ev.AcceptanceCreated
		dep, ok := sim.Deployments[p.DeploymentID]
		if !ok {
			return errors.New("acceptance_created references unknown deployment")
		}
		if rec.CallerID != "ops" && rec.CallerID != "team:"+dep.TeamID {
			return errors.New("inconsistent acceptance_created caller_id")
		}
		if rec.Path != "/acceptances" || rec.Status != http.StatusCreated {
			return errors.New("inconsistent acceptance_created idempotency metadata")
		}
		if _, exposed := sim.Exposures[ExposureKey{DeploymentID: p.DeploymentID, AdvisoryID: p.AdvisoryID}]; !exposed {
			return errors.New("acceptance_created references non-open exposure")
		}
		req, err := parseAcceptanceRequest(bodyVal)
		if err != nil || req.DeploymentID != p.DeploymentID || req.AdvisoryID != p.AdvisoryID ||
			!req.Day.Equal(p.From) || !req.Until.Equal(p.Until) {
			return errors.New("acceptance_created canonical_body mismatch")
		}
		return checkResp(struct {
			Acceptance Acceptance `json:"acceptance"`
		}{
			Acceptance: Acceptance{
				DeploymentID: p.DeploymentID,
				AdvisoryID:   p.AdvisoryID,
				From:         p.From,
				Until:        p.Until,
			},
		})

	case "scan_reported":
		p := ev.ScanReported
		if rec.CallerID != "scanner" || rec.Path != "/deployments/"+p.DeploymentID+"/scans" || rec.Status != http.StatusOK {
			return errors.New("inconsistent scan_reported idempotency metadata")
		}
		req, err := parseScanRequest(bodyVal, allowEco)
		if err != nil || !req.Day.Equal(p.Day) || len(req.Packages) != len(p.Packages) {
			return errors.New("scan_reported canonical_body mismatch")
		}
		sortedReq := make([]InstalledPackage, len(req.Packages))
		for i, sp := range req.Packages {
			sortedReq[i] = InstalledPackage{Ecosystem: sp.Ecosystem, Package: sp.Package, Version: sp.Version.Raw}
		}
		sort.Slice(sortedReq, func(i, j int) bool {
			if sortedReq[i].Ecosystem != sortedReq[j].Ecosystem {
				return sortedReq[i].Ecosystem < sortedReq[j].Ecosystem
			}
			return sortedReq[i].Package < sortedReq[j].Package
		})
		for i := range sortedReq {
			if sortedReq[i] != p.Packages[i] {
				return errors.New("scan_reported packages mismatch or unsorted")
			}
		}
		dep, ok := sim.Deployments[p.DeploymentID]
		if !ok {
			return errors.New("scan_reported references unknown deployment")
		}
		win := make([]int, len(dep.Windows))
		copy(win, dep.Windows)
		if effStage == 1 {
			s1Pkgs := make([]Stage1InstalledPackage, len(p.Packages))
			for i, ip := range p.Packages {
				if ip.Ecosystem != EcoPlain {
					return errors.New("stage 1 scan must use plain ecosystem")
				}
				s1Pkgs[i] = Stage1InstalledPackage{Package: ip.Package, Version: ip.Version}
			}
			return checkResp(struct {
				Deployment Stage1DeploymentView `json:"deployment"`
			}{
				Deployment: Stage1DeploymentView{
					DeploymentID: dep.DeploymentID,
					TeamID:       dep.TeamID,
					Criticality:  dep.Criticality,
					Windows:      win,
					Packages:     s1Pkgs,
					LastScanDay:  p.Day.Ptr(),
				},
			})
		}
		if effStage == 4 && dep.LastScanDay != nil && p.Day.Cmp(*dep.LastScanDay) < 0 {
			return checkResp(struct {
				Deployment DeploymentView `json:"deployment"`
			}{
				Deployment: sim.deploymentView(dep),
			})
		}
		return checkResp(struct {
			Deployment DeploymentView `json:"deployment"`
		}{
			Deployment: DeploymentView{
				DeploymentID: dep.DeploymentID,
				TeamID:       dep.TeamID,
				Criticality:  dep.Criticality,
				Windows:      win,
				Packages:     p.Packages,
				LastScanDay:  p.Day.Ptr(),
			},
		})

	case "deployment_changed":
		p := ev.DeploymentChanged
		if rec.CallerID != "ops" || rec.Path != "/deployments/"+p.DeploymentID+"/changes" || rec.Status != http.StatusOK {
			return errors.New("inconsistent deployment_changed idempotency metadata")
		}
		req, err := parseChangeRequest(bodyVal)
		if err != nil || !req.Day.Equal(p.Day) {
			return errors.New("deployment_changed canonical_body mismatch")
		}
		if (req.Criticality == nil) != (p.Criticality == nil) || (req.Criticality != nil && *req.Criticality != *p.Criticality) {
			return errors.New("deployment_changed criticality mismatch")
		}
		if (req.Windows == nil) != (p.Windows == nil) || !intsEqual(req.Windows, p.Windows) {
			return errors.New("deployment_changed windows mismatch")
		}
		dep, ok := sim.Deployments[p.DeploymentID]
		if !ok {
			return errors.New("deployment_changed references unknown deployment")
		}
		if effStage == 1 {
			view := sim.stage1DeploymentView(dep)
			if p.Criticality != nil {
				view.Criticality = *p.Criticality
			}
			if p.Windows != nil {
				win := make([]int, len(p.Windows))
				copy(win, p.Windows)
				view.Windows = win
			}
			return checkResp(struct {
				Deployment Stage1DeploymentView `json:"deployment"`
			}{Deployment: view})
		}
		view := sim.deploymentView(dep)
		if p.Criticality != nil {
			view.Criticality = *p.Criticality
		}
		if p.Windows != nil {
			win := make([]int, len(p.Windows))
			copy(win, p.Windows)
			view.Windows = win
		}
		return checkResp(struct {
			Deployment DeploymentView `json:"deployment"`
		}{Deployment: view})

	case "plan_created":
		p := ev.PlanCreated
		if rec.CallerID != "ops" || rec.Path != "/plans" || rec.Status != http.StatusCreated {
			return errors.New("inconsistent plan_created idempotency metadata")
		}
		req, err := parsePlanRequest(bodyVal)
		if err != nil || !req.Day.Equal(p.Day) || req.Slots != p.Slots {
			return errors.New("plan_created canonical_body mismatch")
		}
		switch effStage {
		case 1:
			s1Ups := make([]Stage1Upgrade, len(p.Upgrades))
			for i, u := range p.Upgrades {
				if u.Ecosystem != EcoPlain {
					return errors.New("stage 1 plan must use plain ecosystem")
				}
				s1Ups[i] = Stage1Upgrade{
					DeploymentID: u.DeploymentID,
					Package:      u.Package,
					Version:      u.Version,
				}
			}
			expectedS1 := sim.computeStage1Plan(p.Day, p.Slots)
			if len(s1Ups) != len(expectedS1) {
				return errors.New("stage 1 plan_created upgrades do not match accepted stage 1 planner")
			}
			for i := range s1Ups {
				if s1Ups[i] != expectedS1[i] {
					return errors.New("stage 1 plan_created upgrades do not match accepted stage 1 planner")
				}
			}
			return checkResp(struct {
				Plan Stage1Plan `json:"plan"`
			}{
				Plan: Stage1Plan{Day: p.Day, Slots: p.Slots, Upgrades: s1Ups},
			})

		case 2:
			expectedS2 := sim.computeStage2Plan(p.Day, p.Slots)
			if len(p.Upgrades) != len(expectedS2) {
				return errors.New("stage 2 plan_created upgrades do not match accepted stage 2 planner")
			}
			for i := range p.Upgrades {
				if p.Upgrades[i] != expectedS2[i] {
					return errors.New("stage 2 plan_created upgrades do not match accepted stage 2 planner")
				}
			}
			return checkResp(struct {
				Plan *Plan `json:"plan"`
			}{Plan: p})

		default:
			expectedS3 := sim.computePlan(p.Day, p.Slots)
			if len(p.Upgrades) != len(expectedS3) {
				return errors.New("stage 3 plan_created upgrades do not match stage 3 planner")
			}
			for i := range p.Upgrades {
				if p.Upgrades[i] != expectedS3[i] {
					return errors.New("stage 3 plan_created upgrades do not match stage 3 planner")
				}
			}
			return checkResp(struct {
				Plan *Plan `json:"plan"`
			}{Plan: p})
		}

	case "idempotency_recorded":
		return validateImportedRefusal(sim, rec, bodyVal, gotRespCanon, effStage)

	default:
		return fmt.Errorf("unexpected event type %q", ev.Type)
	}
}

func validateImportedRefusal(sim *State, rec *IdempotencyRecord, bodyVal *jval, gotRespCanon string, effStage int) error {
	var wantStatus int
	var wantCode string
	var wantMsg string
	allowEco := effStage >= 2
	allowReqs := effStage >= 3

	segs := strings.Split(strings.TrimPrefix(rec.Path, "/"), "/")
	switch {
	case rec.Path == "/tokens":
		if rec.CallerID != "ops" {
			return errors.New("refusal caller mismatch for /tokens")
		}
		req, err := parseTokenRequest(bodyVal)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if req.TeamID != "" && !sim.Teams[req.TeamID] {
			wantStatus, wantCode, wantMsg = http.StatusNotFound, "not_found", errMsgUnknownTeam
		} else if sim.SeenTokens[req.Token] {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "token_taken", errMsgTokenTaken
		} else {
			return errors.New("recorded refusal for /tokens would not have been refused")
		}

	case rec.Path == "/releases":
		if rec.CallerID != "feed" {
			return errors.New("refusal caller mismatch for /releases")
		}
		req, err := parseReleaseRequest(bodyVal, allowEco, allowReqs)
		if err != nil {
			return err
		}
		pk := PkgKey{Ecosystem: req.Ecosystem, Package: req.Package}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if _, exists := sim.Releases[pk][req.Version.Canonical]; exists {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "already_released", errMsgAlreadyReleased
		} else {
			return errors.New("recorded refusal for /releases would not have been refused")
		}

	case rec.Path == "/yanks":
		if effStage == 1 {
			return errors.New("/yanks refusal not valid in stage 1")
		}
		if rec.CallerID != "feed" {
			return errors.New("refusal caller mismatch for /yanks")
		}
		req, err := parseYankRequest(bodyVal)
		if err != nil {
			return err
		}
		pk := PkgKey{Ecosystem: req.Ecosystem, Package: req.Package}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if relRec, exists := sim.Releases[pk][req.Version.Canonical]; !exists {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "unknown_release", errMsgUnknownRelease
		} else if relRec.Yanked {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "already_yanked", errMsgAlreadyYanked
		} else {
			return errors.New("recorded refusal for /yanks would not have been refused")
		}

	case rec.Path == "/freezes":
		if effStage == 1 {
			return errors.New("/freezes refusal not valid in stage 1")
		}
		var callerTeam string
		isTeam := false
		if rec.CallerID == "ops" {
		} else if strings.HasPrefix(rec.CallerID, "team:") && sim.Teams[rec.CallerID[5:]] {
			isTeam = true
			callerTeam = rec.CallerID[5:]
		} else {
			return errors.New("refusal caller mismatch for /freezes")
		}
		req, err := parseFreezeRequest(bodyVal)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else {
			dep, exists := sim.Deployments[req.DeploymentID]
			if !exists || (isTeam && dep.TeamID != callerTeam) {
				wantStatus, wantCode, wantMsg = http.StatusNotFound, "not_found", errMsgUnknownDeploy
			} else {
				return errors.New("recorded refusal for /freezes would not have been refused")
			}
		}

	case rec.Path == "/advisories":
		if rec.CallerID != "feed" {
			return errors.New("refusal caller mismatch for /advisories")
		}
		req, err := parseAdvisoryRequest(bodyVal, allowEco)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if _, exists := sim.Advisories[req.AdvisoryID]; exists {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "already_exists", errMsgAlreadyExists
		} else {
			return errors.New("recorded refusal for /advisories would not have been refused")
		}

	case len(segs) == 3 && segs[0] == "advisories" && segs[2] == "exploited":
		if rec.CallerID != "feed" {
			return errors.New("refusal caller mismatch for /advisories/{id}/exploited")
		}
		adv, ok := sim.Advisories[segs[1]]
		if !ok {
			return errors.New("refusal references unknown advisory_id in path")
		}
		req, err := parseExploitedRequest(bodyVal, effStage >= 4)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if effStage >= 4 && adv.WithdrawnDay != nil {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "withdrawn", errMsgWithdrawn
		} else if adv.ExploitedDay != nil {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "already_exploited", errMsgAlreadyExploited
		} else if effStage >= 4 && req.Since != nil && req.Since.Cmp(adv.PublishedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "before_publication", errMsgBeforePub
		} else {
			return errors.New("recorded refusal for /advisories/{id}/exploited would not have been refused")
		}

	case len(segs) == 3 && segs[0] == "advisories" && segs[2] == "amendments":
		if effStage < 4 {
			return errors.New("/advisories/{id}/amendments refusal not valid before stage 4")
		}
		if rec.CallerID != "feed" {
			return errors.New("refusal caller mismatch for /advisories/{id}/amendments")
		}
		adv, ok := sim.Advisories[segs[1]]
		if !ok {
			return errors.New("refusal references unknown advisory_id in path")
		}
		req, err := parseAmendmentRequest(bodyVal, adv.Ecosystem)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if adv.WithdrawnDay != nil {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "withdrawn", errMsgWithdrawn
		} else {
			return errors.New("recorded refusal for /advisories/{id}/amendments would not have been refused")
		}

	case len(segs) == 3 && segs[0] == "advisories" && segs[2] == "withdrawal":
		if effStage < 4 {
			return errors.New("/advisories/{id}/withdrawal refusal not valid before stage 4")
		}
		if rec.CallerID != "feed" {
			return errors.New("refusal caller mismatch for /advisories/{id}/withdrawal")
		}
		adv, ok := sim.Advisories[segs[1]]
		if !ok {
			return errors.New("refusal references unknown advisory_id in path")
		}
		req, err := parseWithdrawalRequest(bodyVal)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if adv.WithdrawnDay != nil {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "withdrawn", errMsgWithdrawn
		} else {
			return errors.New("recorded refusal for /advisories/{id}/withdrawal would not have been refused")
		}

	case rec.Path == "/acceptances":
		if effStage < 4 {
			return errors.New("/acceptances refusal not valid before stage 4")
		}
		var callerTeam string
		isTeam := false
		if rec.CallerID == "ops" {
		} else if strings.HasPrefix(rec.CallerID, "team:") && sim.Teams[rec.CallerID[5:]] {
			isTeam = true
			callerTeam = rec.CallerID[5:]
		} else {
			return errors.New("refusal caller mismatch for /acceptances")
		}
		req, err := parseAcceptanceRequest(bodyVal)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else {
			dep, exists := sim.Deployments[req.DeploymentID]
			if !exists || (isTeam && dep.TeamID != callerTeam) {
				wantStatus, wantCode, wantMsg = http.StatusNotFound, "not_found", errMsgUnknownDeploy
			} else if _, exposed := sim.Exposures[ExposureKey{DeploymentID: req.DeploymentID, AdvisoryID: req.AdvisoryID}]; !exposed {
				wantStatus, wantCode, wantMsg = http.StatusConflict, "not_exposed", errMsgNotExposed
			} else {
				return errors.New("recorded refusal for /acceptances would not have been refused")
			}
		}

	case len(segs) == 3 && segs[0] == "deployments" && segs[2] == "scans":
		if rec.CallerID != "scanner" {
			return errors.New("refusal caller mismatch for /deployments/{id}/scans")
		}
		if _, ok := sim.Deployments[segs[1]]; !ok {
			return errors.New("refusal references unknown deployment_id in path")
		}
		req, err := parseScanRequest(bodyVal, allowEco)
		if err != nil {
			return err
		}
		isStale := false
		if effStage >= 4 {
			isStale = req.Day.AddInt64(14).Cmp(sim.HighestAcceptedDay) < 0 || req.Day.Cmp(sim.MinKnownDay) < 0
		} else {
			isStale = req.Day.Cmp(sim.HighestAcceptedDay) < 0
		}
		if isStale {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else {
			hasUnknown := false
			for _, sp := range req.Packages {
				pk := PkgKey{Ecosystem: sp.Ecosystem, Package: sp.Package}
				if _, released := sim.Releases[pk][sp.Version.Canonical]; !released {
					hasUnknown = true
					break
				}
			}
			if !hasUnknown {
				return errors.New("recorded refusal for /deployments/{id}/scans would not have been refused")
			}
			wantStatus, wantCode, wantMsg = http.StatusConflict, "unknown_release", errMsgUnknownRelease
		}

	case len(segs) == 3 && segs[0] == "deployments" && segs[2] == "changes":
		if rec.CallerID != "ops" {
			return errors.New("refusal caller mismatch for /deployments/{id}/changes")
		}
		if _, ok := sim.Deployments[segs[1]]; !ok {
			return errors.New("refusal references unknown deployment_id in path")
		}
		req, err := parseChangeRequest(bodyVal)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else {
			return errors.New("recorded refusal for /deployments/{id}/changes would not have been refused")
		}

	case rec.Path == "/plans":
		if rec.CallerID != "ops" {
			return errors.New("refusal caller mismatch for /plans")
		}
		req, err := parsePlanRequest(bodyVal)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if _, exists := sim.Plans[req.Day.String()]; exists {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "already_planned", errMsgAlreadyPlanned
		} else {
			return errors.New("recorded refusal for /plans would not have been refused")
		}

	default:
		return fmt.Errorf("invalid path %q in recorded refusal", rec.Path)
	}

	if rec.Status != wantStatus {
		return fmt.Errorf("refusal status %d does not match expected %d", rec.Status, wantStatus)
	}
	expectedResp := makeErrorJSON(wantCode, wantMsg)
	wantCanon, err := canonicalizeJSONBytes(expectedResp)
	if err != nil {
		return err
	}
	if gotRespCanon != wantCanon {
		return errors.New("refusal response_json does not match expected refusal response")
	}
	rec.ResponseJSON = expectedResp
	return nil
}

func parseImportIdempotency(v *jval) (*IdempotencyRecord, error) {
	obj, err := requireObject(v, map[string]bool{
		"caller_id":      true,
		"key":            true,
		"path":           true,
		"canonical_body": true,
		"status":         true,
		"response_json":  true,
	})
	if err != nil {
		return nil, err
	}
	callerID, err := requireString(obj, "caller_id")
	if err != nil {
		return nil, err
	}
	key, err := requireString(obj, "key")
	if err != nil {
		return nil, err
	}
	if _, err := validateIdempotencyHeader([]string{key}); err != nil {
		return nil, err
	}
	path, err := requireString(obj, "path")
	if err != nil || len(path) == 0 || path[0] != '/' {
		return nil, errors.New("invalid path in idempotency record")
	}
	canon, err := requireString(obj, "canonical_body")
	if err != nil {
		return nil, err
	}
	parsedCanon, err := parseStrictJSON([]byte(canon))
	if err != nil || parsedCanon.kind != jObject {
		return nil, errors.New("invalid canonical_body in idempotency record")
	}
	status, err := requireInt64(obj, "status", 100, 599, true)
	if err != nil {
		return nil, err
	}
	respVal, ok := obj["response_json"]
	if !ok || respVal.kind != jObject {
		return nil, errors.New("response_json must be a JSON object")
	}
	return &IdempotencyRecord{
		CallerID:      callerID,
		Key:           key,
		Path:          path,
		CanonicalBody: canon,
		Status:        int(status),
		ResponseJSON:  json.RawMessage(respVal.canonical()),
	}, nil
}

func parseImportEvent(v *jval, docStage int) (Event, error) {
	if v == nil || v.kind != jObject {
		return Event{}, errors.New("event must be a JSON object")
	}
	evType, err := requireString(v.obj, "type")
	if err != nil {
		return Event{}, err
	}

	var originStage int
	if docStage >= 2 {
		if osVal, hasOS := v.obj["origin_stage"]; hasOS {
			n, err := parseStrictInt64(osVal, "origin_stage")
			if err != nil {
				return Event{}, errors.New("invalid origin_stage")
			}
			if docStage == 2 && n != 1 {
				return Event{}, errors.New("origin_stage must be 1 in stage 2 document")
			}
			if docStage == 3 && n != 1 && n != 2 {
				return Event{}, errors.New("origin_stage must be 1 or 2 in stage 3 document")
			}
			if docStage == 4 && n != 1 && n != 2 && n != 3 {
				return Event{}, errors.New("origin_stage must be 1, 2, or 3 in stage 4 document")
			}
			originStage = int(n)
		}
	}

	allowedTop := func(extra ...string) map[string]bool {
		m := map[string]bool{"type": true}
		if docStage >= 2 {
			m["origin_stage"] = true
		}
		for _, k := range extra {
			m[k] = true
		}
		return m
	}

	switch evType {
	case "reset":
		obj, err := requireObject(v, map[string]bool{"type": true, "reset": true})
		if err != nil {
			return Event{}, err
		}
		rd, err := parseResetData(obj["reset"])
		if err != nil {
			return Event{}, err
		}
		return Event{Type: "reset", Reset: &rd}, nil

	case "token_rotated":
		obj, err := requireObject(v, allowedTop("token_rotated", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		tr, err := parseTokenRequest(obj["token_rotated"])
		if err != nil {
			return Event{}, err
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "token_rotated",
			OriginStage: originStage,
			TokenRotated: &TokenRotatedPayload{
				Role:   tr.Role,
				TeamID: tr.TeamID,
				Token:  tr.Token,
				Day:    tr.Day,
			},
			Idempotency: idem,
		}, nil

	case "release_published":
		obj, err := requireObject(v, allowedTop("release_published", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		var eco string
		var pkg string
		var ver EcoVersion
		var day Day
		reqs := make([]ReleaseRequirement, 0)

		switch docStage {
		case 1:
			rr, err := parseReleaseRequest(obj["release_published"], false, false)
			if err != nil {
				return Event{}, err
			}
			eco, pkg, ver, day = EcoPlain, rr.Package, rr.Version, rr.Day
		case 2:
			po, err := requireObject(obj["release_published"], map[string]bool{
				"ecosystem": true, "package": true, "version": true, "day": true,
			})
			if err != nil {
				return Event{}, err
			}
			eco, err = requireEcosystem(po)
			if err != nil {
				return Event{}, err
			}
			pkg, err = requirePackageName(po, "package")
			if err != nil {
				return Event{}, err
			}
			ver, err = requireEcoVersion(po, "version", eco)
			if err != nil {
				return Event{}, err
			}
			day, err = requireDay(po, "day")
			if err != nil {
				return Event{}, err
			}
		case 3, 4:
			po, err := requireObject(obj["release_published"], map[string]bool{
				"ecosystem": true, "package": true, "version": true, "day": true, "requires": true,
			})
			if err != nil {
				return Event{}, err
			}
			eco, err = requireEcosystem(po)
			if err != nil {
				return Event{}, err
			}
			pkg, err = requirePackageName(po, "package")
			if err != nil {
				return Event{}, err
			}
			ver, err = requireEcoVersion(po, "version", eco)
			if err != nil {
				return Event{}, err
			}
			day, err = requireDay(po, "day")
			if err != nil {
				return Event{}, err
			}
			rawReqs, hasReqs := po["requires"]
			if !hasReqs {
				return Event{}, errors.New("missing requires in stage 3 release_published event")
			}
			reqs, err = parseReleaseRequirements(rawReqs, eco, pkg)
			if err != nil {
				return Event{}, err
			}
		}

		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "release_published",
			OriginStage: originStage,
			ReleasePublished: &ReleasePayload{
				Ecosystem: eco,
				Package:   pkg,
				Version:   ver.Raw,
				Day:       day,
				Requires:  reqs,
			},
			Idempotency: idem,
		}, nil

	case "release_yanked":
		if docStage == 1 {
			return Event{}, errors.New("release_yanked not allowed in stage 1 import")
		}
		obj, err := requireObject(v, allowedTop("release_yanked", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		po, err := requireObject(obj["release_yanked"], map[string]bool{
			"ecosystem": true, "package": true, "version": true, "day": true,
		})
		if err != nil {
			return Event{}, err
		}
		eco, err := requireEcosystem(po)
		if err != nil {
			return Event{}, err
		}
		pkg, err := requirePackageName(po, "package")
		if err != nil {
			return Event{}, err
		}
		ver, err := requireEcoVersion(po, "version", eco)
		if err != nil {
			return Event{}, err
		}
		day, err := requireDay(po, "day")
		if err != nil {
			return Event{}, err
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "release_yanked",
			OriginStage: originStage,
			ReleaseYanked: &YankPayload{
				Ecosystem: eco,
				Package:   pkg,
				Version:   ver.Raw,
				Day:       day,
			},
			Idempotency: idem,
		}, nil

	case "freeze_created":
		if docStage == 1 {
			return Event{}, errors.New("freeze_created not allowed in stage 1 import")
		}
		obj, err := requireObject(v, allowedTop("freeze_created", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		fr, err := parseFreezeRequest(obj["freeze_created"])
		if err != nil {
			return Event{}, err
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "freeze_created",
			OriginStage: originStage,
			FreezeCreated: &FreezePayload{
				DeploymentID: fr.DeploymentID,
				From:         fr.From,
				Until:        fr.Until,
				Day:          fr.Day,
			},
			Idempotency: idem,
		}, nil

	case "advisory_published":
		obj, err := requireObject(v, allowedTop("advisory_published", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		var ar AdvisoryRequest
		if docStage == 1 {
			ar, err = parseAdvisoryRequest(obj["advisory_published"], false)
			if err != nil {
				return Event{}, err
			}
		} else {
			po, err := requireObject(obj["advisory_published"], map[string]bool{
				"advisory_id": true, "ecosystem": true, "package": true,
				"ranges": true, "severity": true, "likelihood": true, "day": true,
			})
			if err != nil {
				return Event{}, err
			}
			if _, hasEco := po["ecosystem"]; !hasEco {
				return Event{}, errors.New("missing ecosystem in stage 2/3 advisory event")
			}
			ar, err = parseAdvisoryRequest(obj["advisory_published"], true)
			if err != nil {
				return Event{}, err
			}
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "advisory_published",
			OriginStage: originStage,
			AdvisoryPublished: &AdvisoryPayload{
				AdvisoryID: ar.AdvisoryID,
				Ecosystem:  ar.Ecosystem,
				Package:    ar.Package,
				Ranges:     ar.Ranges,
				Severity:   ar.Severity,
				Likelihood: ar.Likelihood,
				Day:        ar.Day,
			},
			Idempotency: idem,
		}, nil

	case "advisory_amended":
		if docStage < 4 {
			return Event{}, errors.New("advisory_amended not allowed before stage 4 import")
		}
		obj, err := requireObject(v, allowedTop("advisory_amended", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		po, err := requireObject(obj["advisory_amended"], map[string]bool{
			"advisory_id": true, "day": true, "ranges": true, "severity": true,
		})
		if err != nil {
			return Event{}, err
		}
		advID, err := requireID(po, "advisory_id")
		if err != nil {
			return Event{}, err
		}
		day, err := requireDay(po, "day")
		if err != nil {
			return Event{}, err
		}
		_, hasRanges := po["ranges"]
		_, hasSev := po["severity"]
		if !hasRanges && !hasSev {
			return Event{}, errors.New("advisory_amended needs ranges or severity")
		}
		var ranges []Range
		if hasRanges {
			rawRanges, err := requireArray(po, "ranges")
			if err != nil {
				return Event{}, err
			}
			if len(rawRanges) < 1 || len(rawRanges) > 10 {
				return Event{}, errors.New("advisory_amended ranges must have 1 to 10 items")
			}
			ranges = make([]Range, 0, len(rawRanges))
			for _, rr := range rawRanges {
				ro, err := requireObject(rr, map[string]bool{"introduced": true, "fixed": true})
				if err != nil {
					return Event{}, err
				}
				var introPtr, fixedPtr *string
				if iv, ok := ro["introduced"]; ok && iv.kind != jNull {
					if iv.kind != jString {
						return Event{}, errors.New("introduced must be string or null")
					}
					s := iv.str
					introPtr = &s
				}
				if fv, ok := ro["fixed"]; ok && fv.kind != jNull {
					if fv.kind != jString {
						return Event{}, errors.New("fixed must be string or null")
					}
					s := fv.str
					fixedPtr = &s
				}
				ranges = append(ranges, Range{Introduced: introPtr, Fixed: fixedPtr})
			}
		}
		var sevPtr *int
		if hasSev {
			sev, err := requireInt64(po, "severity", 0, 100, true)
			if err != nil {
				return Event{}, err
			}
			sv := int(sev)
			sevPtr = &sv
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "advisory_amended",
			OriginStage: originStage,
			AdvisoryAmended: &AdvisoryAmendedPayload{
				AdvisoryID: advID,
				Day:        day,
				Ranges:     ranges,
				Severity:   sevPtr,
			},
			Idempotency: idem,
		}, nil

	case "advisory_withdrawn":
		if docStage < 4 {
			return Event{}, errors.New("advisory_withdrawn not allowed before stage 4 import")
		}
		obj, err := requireObject(v, allowedTop("advisory_withdrawn", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		po, err := requireObject(obj["advisory_withdrawn"], map[string]bool{"advisory_id": true, "day": true})
		if err != nil {
			return Event{}, err
		}
		advID, err := requireID(po, "advisory_id")
		if err != nil {
			return Event{}, err
		}
		day, err := requireDay(po, "day")
		if err != nil {
			return Event{}, err
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "advisory_withdrawn",
			OriginStage: originStage,
			AdvisoryWithdrawn: &AdvisoryWithdrawnPayload{
				AdvisoryID: advID,
				Day:        day,
			},
			Idempotency: idem,
		}, nil

	case "advisory_exploited":
		obj, err := requireObject(v, allowedTop("advisory_exploited", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		allowed := map[string]bool{"advisory_id": true, "day": true}
		if docStage >= 4 {
			allowed["since"] = true
		}
		po, err := requireObject(obj["advisory_exploited"], allowed)
		if err != nil {
			return Event{}, err
		}
		advID, err := requireID(po, "advisory_id")
		if err != nil {
			return Event{}, err
		}
		day, err := requireDay(po, "day")
		if err != nil {
			return Event{}, err
		}
		var sincePtr *Day
		if _, hasSince := po["since"]; hasSince {
			sd, err := requireDay(po, "since")
			if err != nil {
				return Event{}, err
			}
			if sd.Cmp(day) > 0 {
				return Event{}, errors.New("since exceeds day in advisory_exploited event")
			}
			sincePtr = sd.Ptr()
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "advisory_exploited",
			OriginStage: originStage,
			AdvisoryExploited: &AdvisoryExploitedPayload{
				AdvisoryID: advID,
				Day:        day,
				Since:      sincePtr,
			},
			Idempotency: idem,
		}, nil

	case "acceptance_created":
		if docStage < 4 {
			return Event{}, errors.New("acceptance_created not allowed before stage 4 import")
		}
		obj, err := requireObject(v, allowedTop("acceptance_created", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		po, err := requireObject(obj["acceptance_created"], map[string]bool{
			"deployment_id": true, "advisory_id": true, "from": true, "until": true,
		})
		if err != nil {
			return Event{}, err
		}
		depID, err := requireID(po, "deployment_id")
		if err != nil {
			return Event{}, err
		}
		advID, err := requireID(po, "advisory_id")
		if err != nil {
			return Event{}, err
		}
		from, err := requireDay(po, "from")
		if err != nil {
			return Event{}, err
		}
		until, err := requireDay(po, "until")
		if err != nil {
			return Event{}, err
		}
		if until.Cmp(from) < 0 {
			return Event{}, errors.New("until before from in acceptance_created event")
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "acceptance_created",
			OriginStage: originStage,
			AcceptanceCreated: &AcceptancePayload{
				DeploymentID: depID,
				AdvisoryID:   advID,
				From:         from,
				Until:        until,
			},
			Idempotency: idem,
		}, nil

	case "scan_reported":
		obj, err := requireObject(v, allowedTop("scan_reported", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		po, err := requireObject(obj["scan_reported"], map[string]bool{
			"deployment_id": true,
			"day":           true,
			"packages":      true,
		})
		if err != nil {
			return Event{}, err
		}
		depID, err := requireID(po, "deployment_id")
		if err != nil {
			return Event{}, err
		}
		day, err := requireDay(po, "day")
		if err != nil {
			return Event{}, err
		}
		rawPkgs, err := requireArray(po, "packages")
		if err != nil {
			return Event{}, err
		}
		pkgAllowed := map[string]bool{"package": true, "version": true}
		if docStage >= 2 {
			pkgAllowed["ecosystem"] = true
		}
		seen := make(map[PkgKey]bool, len(rawPkgs))
		pkgs := make([]InstalledPackage, 0, len(rawPkgs))
		for _, rp := range rawPkgs {
			item, err := requireObject(rp, pkgAllowed)
			if err != nil {
				return Event{}, err
			}
			eco := EcoPlain
			if docStage >= 2 {
				eco, err = requireEcosystem(item)
				if err != nil {
					return Event{}, err
				}
			}
			pkg, err := requirePackageName(item, "package")
			if err != nil {
				return Event{}, err
			}
			pk := PkgKey{Ecosystem: eco, Package: pkg}
			if seen[pk] {
				return Event{}, errors.New("duplicate package in scan event")
			}
			seen[pk] = true
			ver, err := requireEcoVersion(item, "version", eco)
			if err != nil {
				return Event{}, err
			}
			pkgs = append(pkgs, InstalledPackage{Ecosystem: eco, Package: pkg, Version: ver.Raw})
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "scan_reported",
			OriginStage: originStage,
			ScanReported: &ScanPayload{
				DeploymentID: depID,
				Day:          day,
				Packages:     pkgs,
			},
			Idempotency: idem,
		}, nil

	case "deployment_changed":
		obj, err := requireObject(v, allowedTop("deployment_changed", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		po, err := requireObject(obj["deployment_changed"], map[string]bool{
			"deployment_id": true,
			"day":           true,
			"criticality":   true,
			"windows":       true,
		})
		if err != nil {
			return Event{}, err
		}
		depID, err := requireID(po, "deployment_id")
		if err != nil {
			return Event{}, err
		}
		day, err := requireDay(po, "day")
		if err != nil {
			return Event{}, err
		}
		_, hasCrit := po["criticality"]
		_, hasWin := po["windows"]
		if !hasCrit && !hasWin {
			return Event{}, errors.New("deployment_changed needs criticality or windows")
		}
		payload := &DeploymentChangePayload{DeploymentID: depID, Day: day}
		if hasCrit {
			c, err := requireInt64(po, "criticality", 1, 5, true)
			if err != nil {
				return Event{}, err
			}
			ci := int(c)
			payload.Criticality = &ci
		}
		if hasWin {
			w, err := parseWindows(po["windows"])
			if err != nil {
				return Event{}, err
			}
			payload.Windows = w
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:              "deployment_changed",
			OriginStage:       originStage,
			DeploymentChanged: payload,
			Idempotency:       idem,
		}, nil

	case "plan_created":
		obj, err := requireObject(v, allowedTop("plan_created", "idempotency"))
		if err != nil {
			return Event{}, err
		}
		po, err := requireObject(obj["plan_created"], map[string]bool{
			"day":      true,
			"slots":    true,
			"upgrades": true,
		})
		if err != nil {
			return Event{}, err
		}
		day, err := requireDay(po, "day")
		if err != nil {
			return Event{}, err
		}
		slots, err := requireInt64(po, "slots", 0, 1000, true)
		if err != nil {
			return Event{}, err
		}
		rawUps, err := requireArray(po, "upgrades")
		if err != nil {
			return Event{}, err
		}
		upAllowed := map[string]bool{
			"deployment_id": true,
			"package":       true,
			"version":       true,
		}
		if docStage >= 2 {
			upAllowed["ecosystem"] = true
		}
		ups := make([]Upgrade, 0, len(rawUps))
		for _, ru := range rawUps {
			uo, err := requireObject(ru, upAllowed)
			if err != nil {
				return Event{}, err
			}
			did, err := requireID(uo, "deployment_id")
			if err != nil {
				return Event{}, err
			}
			eco := EcoPlain
			if docStage >= 2 {
				eco, err = requireEcosystem(uo)
				if err != nil {
					return Event{}, err
				}
			}
			pkg, err := requirePackageName(uo, "package")
			if err != nil {
				return Event{}, err
			}
			ver, err := requireEcoVersion(uo, "version", eco)
			if err != nil {
				return Event{}, err
			}
			ups = append(ups, Upgrade{DeploymentID: did, Ecosystem: eco, Package: pkg, Version: ver.Raw})
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "plan_created",
			OriginStage: originStage,
			PlanCreated: &Plan{
				Day:      day,
				Slots:    int(slots),
				Upgrades: ups,
			},
			Idempotency: idem,
		}, nil

	case "idempotency_recorded":
		obj, err := requireObject(v, allowedTop("idempotency"))
		if err != nil {
			return Event{}, err
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "idempotency_recorded",
			OriginStage: originStage,
			Idempotency: idem,
		}, nil

	default:
		return Event{}, fmt.Errorf("unknown event type %q", evType)
	}
}
