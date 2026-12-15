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
	Package string `json:"package"`
	Version string `json:"version"`
	Day     Day    `json:"day"`
}

type AdvisoryPayload struct {
	AdvisoryID string  `json:"advisory_id"`
	Package    string  `json:"package"`
	Ranges     []Range `json:"ranges"`
	Severity   int     `json:"severity"`
	Likelihood int     `json:"likelihood"`
	Day        Day     `json:"day"`
}

type AdvisoryExploitedPayload struct {
	AdvisoryID string `json:"advisory_id"`
	Day        Day    `json:"day"`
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
	Reset             *ResetData                `json:"reset,omitempty"`
	Import            []Event                   `json:"import,omitempty"`
	Idempotency       *IdempotencyRecord        `json:"idempotency,omitempty"`
	TokenRotated      *TokenRotatedPayload      `json:"token_rotated,omitempty"`
	ReleasePublished  *ReleasePayload           `json:"release_published,omitempty"`
	AdvisoryPublished *AdvisoryPayload          `json:"advisory_published,omitempty"`
	AdvisoryExploited *AdvisoryExploitedPayload `json:"advisory_exploited,omitempty"`
	ScanReported      *ScanPayload              `json:"scan_reported,omitempty"`
	DeploymentChanged *DeploymentChangePayload  `json:"deployment_changed,omitempty"`
	PlanCreated       *Plan                     `json:"plan_created,omitempty"`
}

type ExportDocument struct {
	Schema string  `json:"schema"`
	Events []Event `json:"events"`
}

// State holds the derived in-memory state for the current epoch.
type State struct {
	Teams              map[string]bool
	Deployments        map[string]*Deployment
	ActiveTokens       map[string]Caller
	SeenTokens         map[string]bool
	CallerToken        map[string]string
	HighestAcceptedDay Day
	Releases           map[string]map[Version]Day
	ReleaseVersions    map[string][]Version
	Advisories         map[string]*Advisory
	AdvisoriesByPkg    map[string][]*Advisory
	Exposures          map[ExposureKey]*Exposure
	Plans              map[string]*Plan
	Idempotency        map[IdempotencyKey]*IdempotencyRecord
	EpochEvents        []Event
}

func newEmptyState() *State {
	return &State{
		Teams:              make(map[string]bool),
		Deployments:        make(map[string]*Deployment),
		ActiveTokens:       make(map[string]Caller),
		SeenTokens:         make(map[string]bool),
		CallerToken:        make(map[string]string),
		HighestAcceptedDay: DayZero(),
		Releases:           make(map[string]map[Version]Day),
		ReleaseVersions:    make(map[string][]Version),
		Advisories:         make(map[string]*Advisory),
		AdvisoriesByPkg:    make(map[string][]*Advisory),
		Exposures:          make(map[ExposureKey]*Exposure),
		Plans:              make(map[string]*Plan),
		Idempotency:        make(map[IdempotencyKey]*IdempotencyRecord),
		EpochEvents:        make([]Event, 0),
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
			Packages:     make(map[string]Version),
			LastScanDay:  nil,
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
	ver, ok := ParseVersion(p.Version)
	if !ok {
		return errors.New("invalid version in release_published")
	}
	if s.Releases[p.Package] == nil {
		s.Releases[p.Package] = make(map[Version]Day)
	}
	if _, exists := s.Releases[p.Package][ver]; exists {
		return errors.New("duplicate release")
	}
	s.Releases[p.Package][ver] = p.Day.Clone()
	vers := s.ReleaseVersions[p.Package]
	idx := sort.Search(len(vers), func(i int) bool {
		return vers[i].Compare(ver) >= 0
	})
	vers = append(vers, Version{})
	copy(vers[idx+1:], vers[idx:])
	vers[idx] = ver
	s.ReleaseVersions[p.Package] = vers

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
	ranges := make([]Range, len(p.Ranges))
	for i, r := range p.Ranges {
		c := r.Clone()
		if c.Introduced != nil {
			v, ok := ParseVersion(*c.Introduced)
			if !ok {
				return errors.New("invalid introduced version")
			}
			c.introVer = &v
		}
		if c.Fixed != nil {
			v, ok := ParseVersion(*c.Fixed)
			if !ok {
				return errors.New("invalid fixed version")
			}
			c.fixedVer = &v
		}
		ranges[i] = c
	}
	adv := &Advisory{
		AdvisoryID:   p.AdvisoryID,
		Package:      p.Package,
		Ranges:       ranges,
		Severity:     p.Severity,
		Likelihood:   p.Likelihood,
		PublishedDay: p.Day.Clone(),
		ExploitedDay: nil,
	}
	s.Advisories[adv.AdvisoryID] = adv
	s.AdvisoriesByPkg[adv.Package] = append(s.AdvisoriesByPkg[adv.Package], adv)

	fixBy := p.Day.AddInt64(slaDays(adv.Severity))
	for _, dep := range s.Deployments {
		if ver, installed := dep.Packages[adv.Package]; installed && adv.Matches(ver) {
			key := ExposureKey{DeploymentID: dep.DeploymentID, AdvisoryID: adv.AdvisoryID}
			s.Exposures[key] = &Exposure{
				DeploymentID: dep.DeploymentID,
				AdvisoryID:   adv.AdvisoryID,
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
	if adv.ExploitedDay != nil {
		return errors.New("advisory already exploited")
	}
	adv.ExploitedDay = p.Day.Ptr()
	s.advanceDay(p.Day)
	return nil
}

func (s *State) applyScanReported(p *ScanPayload) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in scan_reported")
	}
	dep, ok := s.Deployments[p.DeploymentID]
	if !ok {
		return fmt.Errorf("unknown deployment %q", p.DeploymentID)
	}
	newPkgs := make(map[string]Version, len(p.Packages))
	for _, ip := range p.Packages {
		ver, ok := ParseVersion(ip.Version)
		if !ok {
			return errors.New("invalid version in scan")
		}
		if _, released := s.Releases[ip.Package][ver]; !released {
			return fmt.Errorf("unreleased package %s@%s", ip.Package, ip.Version)
		}
		newPkgs[ip.Package] = ver
	}

	affectedPkgs := make(map[string]bool, len(dep.Packages)+len(newPkgs))
	for pkg := range dep.Packages {
		affectedPkgs[pkg] = true
	}
	for pkg := range newPkgs {
		affectedPkgs[pkg] = true
	}

	dep.Packages = newPkgs
	dep.LastScanDay = p.Day.Ptr()

	for pkg := range affectedPkgs {
		ver, installed := newPkgs[pkg]
		for _, adv := range s.AdvisoriesByPkg[pkg] {
			key := ExposureKey{DeploymentID: dep.DeploymentID, AdvisoryID: adv.AdvisoryID}
			if installed && adv.Matches(ver) {
				if existing, open := s.Exposures[key]; open {
					existing.Version = ver
				} else {
					s.Exposures[key] = &Exposure{
						DeploymentID: dep.DeploymentID,
						AdvisoryID:   adv.AdvisoryID,
						Package:      pkg,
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

func (s *State) applyPlanCreated(p *Plan, verifyRules bool) error {
	if p.Day.Cmp(s.HighestAcceptedDay) < 0 {
		return errors.New("stale day in plan_created")
	}
	dayKey := p.Day.String()
	if _, exists := s.Plans[dayKey]; exists {
		return errors.New("plan already exists for day")
	}
	if verifyRules {
		if len(p.Upgrades) > p.Slots {
			return errors.New("plan upgrades exceed slots")
		}
		seenDP := make(map[string]bool, len(p.Upgrades))
		dow := p.Day.Mod7()
		for _, u := range p.Upgrades {
			dep, ok := s.Deployments[u.DeploymentID]
			if !ok {
				return fmt.Errorf("unknown deployment %q in plan", u.DeploymentID)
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
			curVer, installed := dep.Packages[u.Package]
			if !installed {
				return fmt.Errorf("deployment %q does not run package %q", u.DeploymentID, u.Package)
			}
			targetVer, ok := ParseVersion(u.Version)
			if !ok {
				return errors.New("invalid target version in plan")
			}
			if _, released := s.Releases[u.Package][targetVer]; !released {
				return errors.New("unreleased target version in plan")
			}
			if targetVer.Compare(curVer) <= 0 {
				return errors.New("plan target version must be strictly newer than current version")
			}
			dpKey := u.DeploymentID + "\x00" + u.Package
			if seenDP[dpKey] {
				return errors.New("duplicate deployment/package in plan")
			}
			seenDP[dpKey] = true
		}
		// Rule 4 verification: fewer than slots upgrades only when no further allowed upgrade closes an open exposure.
		if len(p.Upgrades) < p.Slots {
			for _, exp := range s.Exposures {
				dpKey := exp.DeploymentID + "\x00" + exp.Package
				if seenDP[dpKey] {
					continue
				}
				dep := s.Deployments[exp.DeploymentID]
				inWin := false
				for _, w := range dep.Windows {
					if w == dow {
						inWin = true
						break
					}
				}
				if !inWin {
					continue
				}
				curVer, installed := dep.Packages[exp.Package]
				if !installed {
					continue
				}
				adv := s.Advisories[exp.AdvisoryID]
				for _, relVer := range s.ReleaseVersions[exp.Package] {
					if relVer.Compare(curVer) > 0 && !adv.Matches(relVer) {
						return errors.New("plan violates rule 4: missed exposure-closing upgrade while slots remained")
					}
				}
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
		s.EpochEvents = append(s.EpochEvents, ev)
		return nil
	case "release_published":
		if ev.ReleasePublished == nil {
			return errors.New("missing release_published payload")
		}
		if err := s.applyReleasePublished(ev.ReleasePublished); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.EpochEvents = append(s.EpochEvents, ev)
		return nil
	case "advisory_published":
		if ev.AdvisoryPublished == nil {
			return errors.New("missing advisory_published payload")
		}
		if err := s.applyAdvisoryPublished(ev.AdvisoryPublished); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.EpochEvents = append(s.EpochEvents, ev)
		return nil
	case "advisory_exploited":
		if ev.AdvisoryExploited == nil {
			return errors.New("missing advisory_exploited payload")
		}
		if err := s.applyAdvisoryExploited(ev.AdvisoryExploited); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.EpochEvents = append(s.EpochEvents, ev)
		return nil
	case "scan_reported":
		if ev.ScanReported == nil {
			return errors.New("missing scan_reported payload")
		}
		if err := s.applyScanReported(ev.ScanReported); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.EpochEvents = append(s.EpochEvents, ev)
		return nil
	case "deployment_changed":
		if ev.DeploymentChanged == nil {
			return errors.New("missing deployment_changed payload")
		}
		if err := s.applyDeploymentChanged(ev.DeploymentChanged); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.EpochEvents = append(s.EpochEvents, ev)
		return nil
	case "plan_created":
		if ev.PlanCreated == nil {
			return errors.New("missing plan_created payload")
		}
		if err := s.applyPlanCreated(ev.PlanCreated, verifyPlanRules); err != nil {
			return err
		}
		s.recordIdempotency(ev.Idempotency)
		s.EpochEvents = append(s.EpochEvents, ev)
		return nil
	case "idempotency_recorded":
		if ev.Idempotency == nil {
			return errors.New("missing idempotency payload")
		}
		s.recordIdempotency(ev.Idempotency)
		s.EpochEvents = append(s.EpochEvents, ev)
		return nil
	default:
		return fmt.Errorf("unknown event type %q", ev.Type)
	}
}

// View helpers

func (s *State) deploymentView(dep *Deployment) DeploymentView {
	win := make([]int, len(dep.Windows))
	copy(win, dep.Windows)

	pkgs := make([]InstalledPackage, 0, len(dep.Packages))
	for pkg, ver := range dep.Packages {
		pkgs = append(pkgs, InstalledPackage{Package: pkg, Version: ver.String()})
	}
	sort.Slice(pkgs, func(i, j int) bool {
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

func (s *State) advisoryView(adv *Advisory) AdvisoryView {
	ranges := make([]Range, len(adv.Ranges))
	for i, r := range adv.Ranges {
		ranges[i] = r.Clone()
	}
	var expDay *Day
	if adv.ExploitedDay != nil {
		expDay = adv.ExploitedDay.Ptr()
	}
	return AdvisoryView{
		AdvisoryID:   adv.AdvisoryID,
		Package:      adv.Package,
		Ranges:       ranges,
		Severity:     adv.Severity,
		Likelihood:   adv.Likelihood,
		PublishedDay: adv.PublishedDay.Clone(),
		ExploitedDay: expDay,
	}
}

func (s *State) exposureWeightOnDay(exp *Exposure, d Day) int64 {
	dep := s.Deployments[exp.DeploymentID]
	adv := s.Advisories[exp.AdvisoryID]
	w := int64(dep.Criticality) * int64(adv.Severity)
	if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(d) <= 0 {
		w *= 10
	}
	if d.Cmp(exp.FixBy) > 0 {
		w *= 5
	}
	return w
}

func (s *State) computeSummary() SummaryView {
	d := s.HighestAcceptedDay
	var res SummaryView
	res.Day = d.Clone()
	for _, exp := range s.Exposures {
		adv := s.Advisories[exp.AdvisoryID]
		res.OpenExposures++
		if d.Cmp(exp.FixBy) > 0 {
			res.Overdue++
		}
		if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(d) <= 0 {
			res.ExploitedOpen++
		}
		res.Risk += s.exposureWeightOnDay(exp, d)
	}
	return res
}

// Store manages thread-safe access to State and crash-safe append-only persistence to events.jsonl.
type Store struct {
	mu      sync.RWMutex
	logPath string
	logFile *os.File
	state   *State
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
		logPath: logPath,
		logFile: f,
		state:   st,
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

// replayLogFile reads complete newline-terminated JSON lines from f, locates the last epoch marker
// (reset or import), and replays from that marker forward. Any trailing partial line without '\n'
// (from an ungraceful crash mid-write) is ignored and flagged for trimming.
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
				// Incomplete trailing line without '\n' -> torn write before crash.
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

	// Find last epoch start (reset or import).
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

// appendEventLocked marshals ev as one JSON line, writes it to events.jsonl, and fsyncs before returning.
// Caller must hold st.mu.Lock().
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

// Strict validation of imported JSON document, events, and idempotency records.

func parseAndValidateImport(v *jval) ([]Event, *State, error) {
	obj, err := requireObject(v, map[string]bool{
		"schema": true,
		"events": true,
	})
	if err != nil {
		return nil, nil, err
	}
	schema, err := requireString(obj, "schema")
	if err != nil {
		return nil, nil, err
	}
	if schema != ExportSchema {
		return nil, nil, errors.New("unsupported export schema")
	}
	rawEvents, err := requireArray(obj, "events")
	if err != nil {
		return nil, nil, err
	}

	events := make([]Event, 0, len(rawEvents))
	sim := newEmptyState()

	for i, re := range rawEvents {
		ev, err := parseImportEvent(re)
		if err != nil {
			return nil, nil, fmt.Errorf("event[%d]: %w", i, err)
		}
		if ev.Type == "reset" {
			if i != 0 {
				return nil, nil, errors.New("reset event only allowed at index 0")
			}
		} else if i == 0 {
			return nil, nil, errors.New("non-empty import must begin with reset event")
		}
		if ev.Type != "reset" {
			if err := validateImportedEventIdempotency(sim, ev); err != nil {
				return nil, nil, fmt.Errorf("event[%d] idempotency: %w", i, err)
			}
		}
		if err := sim.applyEvent(ev, true); err != nil {
			return nil, nil, fmt.Errorf("event[%d] replay: %w", i, err)
		}
		events = append(events, ev)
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
		if (a[i].Introduced == nil) != (b[i].Introduced == nil) {
			return false
		}
		if a[i].Introduced != nil && *a[i].Introduced != *b[i].Introduced {
			return false
		}
		if (a[i].Fixed == nil) != (b[i].Fixed == nil) {
			return false
		}
		if a[i].Fixed != nil && *a[i].Fixed != *b[i].Fixed {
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

// validateImportedEventIdempotency checks that every non-reset imported event's IdempotencyRecord
// (caller_id, key, path, canonical_body, status, response_json) is completely consistent with
// the event payload and the replayed prior state sim.
func validateImportedEventIdempotency(sim *State, ev Event) error {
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
		// Preserve exact original service response bytes (field order and formatting).
		rec.ResponseJSON = json.RawMessage(b)
		return nil
	}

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
		if rec.CallerID != "feed" || rec.Path != "/releases" || rec.Status != http.StatusCreated {
			return errors.New("inconsistent release_published idempotency metadata")
		}
		req, err := parseReleaseRequest(bodyVal)
		if err != nil || req.Package != p.Package || req.Version.String() != p.Version || !req.Day.Equal(p.Day) {
			return errors.New("release_published canonical_body mismatch")
		}
		return checkResp(struct {
			Release *ReleasePayload `json:"release"`
		}{Release: p})

	case "advisory_published":
		p := ev.AdvisoryPublished
		if rec.CallerID != "feed" || rec.Path != "/advisories" || rec.Status != http.StatusCreated {
			return errors.New("inconsistent advisory_published idempotency metadata")
		}
		req, err := parseAdvisoryRequest(bodyVal)
		if err != nil || req.AdvisoryID != p.AdvisoryID || req.Package != p.Package ||
			!rangesEqual(req.Ranges, p.Ranges) || req.Severity != p.Severity ||
			req.Likelihood != p.Likelihood || !req.Day.Equal(p.Day) {
			return errors.New("advisory_published canonical_body mismatch")
		}
		view := AdvisoryView{
			AdvisoryID:   p.AdvisoryID,
			Package:      p.Package,
			Ranges:       p.Ranges,
			Severity:     p.Severity,
			Likelihood:   p.Likelihood,
			PublishedDay: p.Day,
			ExploitedDay: nil,
		}
		return checkResp(struct {
			Advisory AdvisoryView `json:"advisory"`
		}{Advisory: view})

	case "advisory_exploited":
		p := ev.AdvisoryExploited
		if rec.CallerID != "feed" || rec.Path != "/advisories/"+p.AdvisoryID+"/exploited" || rec.Status != http.StatusOK {
			return errors.New("inconsistent advisory_exploited idempotency metadata")
		}
		req, err := parseExploitedRequest(bodyVal)
		if err != nil || !req.Day.Equal(p.Day) {
			return errors.New("advisory_exploited canonical_body mismatch")
		}
		adv, ok := sim.Advisories[p.AdvisoryID]
		if !ok {
			return errors.New("advisory_exploited references unknown advisory")
		}
		view := sim.advisoryView(adv)
		view.ExploitedDay = p.Day.Ptr()
		return checkResp(struct {
			Advisory AdvisoryView `json:"advisory"`
		}{Advisory: view})

	case "scan_reported":
		p := ev.ScanReported
		if rec.CallerID != "scanner" || rec.Path != "/deployments/"+p.DeploymentID+"/scans" || rec.Status != http.StatusOK {
			return errors.New("inconsistent scan_reported idempotency metadata")
		}
		req, err := parseScanRequest(bodyVal)
		if err != nil || !req.Day.Equal(p.Day) || len(req.Packages) != len(p.Packages) {
			return errors.New("scan_reported canonical_body mismatch")
		}
		sortedReq := make([]InstalledPackage, len(req.Packages))
		for i, sp := range req.Packages {
			sortedReq[i] = InstalledPackage{Package: sp.Package, Version: sp.Version.String()}
		}
		sort.Slice(sortedReq, func(i, j int) bool { return sortedReq[i].Package < sortedReq[j].Package })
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
		view := DeploymentView{
			DeploymentID: dep.DeploymentID,
			TeamID:       dep.TeamID,
			Criticality:  dep.Criticality,
			Windows:      win,
			Packages:     p.Packages,
			LastScanDay:  p.Day.Ptr(),
		}
		return checkResp(struct {
			Deployment DeploymentView `json:"deployment"`
		}{Deployment: view})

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
		expectedUpgrades := sim.computePlan(p.Day, p.Slots)
		if len(p.Upgrades) != len(expectedUpgrades) {
			return errors.New("plan_created upgrades do not match deterministic planner output")
		}
		for i := range p.Upgrades {
			if p.Upgrades[i] != expectedUpgrades[i] {
				return errors.New("plan_created upgrades do not match deterministic planner output")
			}
		}
		return checkResp(struct {
			Plan *Plan `json:"plan"`
		}{Plan: p})

	case "idempotency_recorded":
		return validateImportedRefusal(sim, rec, bodyVal, gotRespCanon)

	default:
		return fmt.Errorf("unexpected event type %q", ev.Type)
	}
}

func validateImportedRefusal(sim *State, rec *IdempotencyRecord, bodyVal *jval, gotRespCanon string) error {
	var wantStatus int
	var wantCode string
	var wantMsg string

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
		req, err := parseReleaseRequest(bodyVal)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if _, exists := sim.Releases[req.Package][req.Version]; exists {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "already_released", errMsgAlreadyReleased
		} else {
			return errors.New("recorded refusal for /releases would not have been refused")
		}

	case rec.Path == "/advisories":
		if rec.CallerID != "feed" {
			return errors.New("refusal caller mismatch for /advisories")
		}
		req, err := parseAdvisoryRequest(bodyVal)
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
		req, err := parseExploitedRequest(bodyVal)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else if adv.ExploitedDay != nil {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "already_exploited", errMsgAlreadyExploited
		} else {
			return errors.New("recorded refusal for /advisories/{id}/exploited would not have been refused")
		}

	case len(segs) == 3 && segs[0] == "deployments" && segs[2] == "scans":
		if rec.CallerID != "scanner" {
			return errors.New("refusal caller mismatch for /deployments/{id}/scans")
		}
		if _, ok := sim.Deployments[segs[1]]; !ok {
			return errors.New("refusal references unknown deployment_id in path")
		}
		req, err := parseScanRequest(bodyVal)
		if err != nil {
			return err
		}
		if req.Day.Cmp(sim.HighestAcceptedDay) < 0 {
			wantStatus, wantCode, wantMsg = http.StatusConflict, "stale_time", errMsgStaleTime
		} else {
			hasUnknown := false
			for _, sp := range req.Packages {
				if _, released := sim.Releases[sp.Package][sp.Version]; !released {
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
	// Preserve exact original refusal response bytes.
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

func parseImportEvent(v *jval) (Event, error) {
	if v == nil || v.kind != jObject {
		return Event{}, errors.New("event must be a JSON object")
	}
	evType, err := requireString(v.obj, "type")
	if err != nil {
		return Event{}, err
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
		obj, err := requireObject(v, map[string]bool{"type": true, "token_rotated": true, "idempotency": true})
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
			Type: "token_rotated",
			TokenRotated: &TokenRotatedPayload{
				Role:   tr.Role,
				TeamID: tr.TeamID,
				Token:  tr.Token,
				Day:    tr.Day,
			},
			Idempotency: idem,
		}, nil

	case "release_published":
		obj, err := requireObject(v, map[string]bool{"type": true, "release_published": true, "idempotency": true})
		if err != nil {
			return Event{}, err
		}
		rr, err := parseReleaseRequest(obj["release_published"])
		if err != nil {
			return Event{}, err
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type: "release_published",
			ReleasePublished: &ReleasePayload{
				Package: rr.Package,
				Version: rr.Version.String(),
				Day:     rr.Day,
			},
			Idempotency: idem,
		}, nil

	case "advisory_published":
		obj, err := requireObject(v, map[string]bool{"type": true, "advisory_published": true, "idempotency": true})
		if err != nil {
			return Event{}, err
		}
		ar, err := parseAdvisoryRequest(obj["advisory_published"])
		if err != nil {
			return Event{}, err
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type: "advisory_published",
			AdvisoryPublished: &AdvisoryPayload{
				AdvisoryID: ar.AdvisoryID,
				Package:    ar.Package,
				Ranges:     ar.Ranges,
				Severity:   ar.Severity,
				Likelihood: ar.Likelihood,
				Day:        ar.Day,
			},
			Idempotency: idem,
		}, nil

	case "advisory_exploited":
		obj, err := requireObject(v, map[string]bool{"type": true, "advisory_exploited": true, "idempotency": true})
		if err != nil {
			return Event{}, err
		}
		po, err := requireObject(obj["advisory_exploited"], map[string]bool{"advisory_id": true, "day": true})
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
			Type: "advisory_exploited",
			AdvisoryExploited: &AdvisoryExploitedPayload{
				AdvisoryID: advID,
				Day:        day,
			},
			Idempotency: idem,
		}, nil

	case "scan_reported":
		obj, err := requireObject(v, map[string]bool{"type": true, "scan_reported": true, "idempotency": true})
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
		seen := make(map[string]bool, len(rawPkgs))
		pkgs := make([]InstalledPackage, 0, len(rawPkgs))
		for _, rp := range rawPkgs {
			item, err := requireObject(rp, map[string]bool{"package": true, "version": true})
			if err != nil {
				return Event{}, err
			}
			pkg, err := requirePackageName(item, "package")
			if err != nil {
				return Event{}, err
			}
			if seen[pkg] {
				return Event{}, errors.New("duplicate package in scan event")
			}
			seen[pkg] = true
			ver, err := requireVersion(item, "version")
			if err != nil {
				return Event{}, err
			}
			pkgs = append(pkgs, InstalledPackage{Package: pkg, Version: ver.String()})
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type: "scan_reported",
			ScanReported: &ScanPayload{
				DeploymentID: depID,
				Day:          day,
				Packages:     pkgs,
			},
			Idempotency: idem,
		}, nil

	case "deployment_changed":
		obj, err := requireObject(v, map[string]bool{"type": true, "deployment_changed": true, "idempotency": true})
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
			DeploymentChanged: payload,
			Idempotency:       idem,
		}, nil

	case "plan_created":
		obj, err := requireObject(v, map[string]bool{"type": true, "plan_created": true, "idempotency": true})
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
		ups := make([]Upgrade, 0, len(rawUps))
		for _, ru := range rawUps {
			uo, err := requireObject(ru, map[string]bool{
				"deployment_id": true,
				"package":       true,
				"version":       true,
			})
			if err != nil {
				return Event{}, err
			}
			did, err := requireID(uo, "deployment_id")
			if err != nil {
				return Event{}, err
			}
			pkg, err := requirePackageName(uo, "package")
			if err != nil {
				return Event{}, err
			}
			ver, err := requireVersion(uo, "version")
			if err != nil {
				return Event{}, err
			}
			ups = append(ups, Upgrade{DeploymentID: did, Package: pkg, Version: ver.String()})
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type: "plan_created",
			PlanCreated: &Plan{
				Day:      day,
				Slots:    int(slots),
				Upgrades: ups,
			},
			Idempotency: idem,
		}, nil

	case "idempotency_recorded":
		obj, err := requireObject(v, map[string]bool{"type": true, "idempotency": true})
		if err != nil {
			return Event{}, err
		}
		idem, err := parseImportIdempotency(obj["idempotency"])
		if err != nil {
			return Event{}, err
		}
		return Event{
			Type:        "idempotency_recorded",
			Idempotency: idem,
		}, nil

	default:
		return Event{}, fmt.Errorf("unknown event type %q", evType)
	}
}
