package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStage4PlannerAcceptancesWithdrawnAndFailedUpgrades(t *testing.T) {
	env := newTestEnv(t)
	resp, b := env.req("POST", "/_test/reset", "", "", `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
			{"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [0]}
		],
		"feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops"
	}`)
	env.mustStatus(resp, b, http.StatusNoContent)

	for i, r := range []string{
		`{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"libz","version":"2.0.0","day":0}`,
		`{"ecosystem":"wren","package":"libx","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"libx","version":"2.0.0","day":0}`,
	} {
		resp, b = env.req("POST", "/releases", env.feed, fmt.Sprintf("r-%d", i), r)
		env.mustStatus(resp, b, http.StatusCreated)
	}
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s1",
		`{"day":0,"packages":[{"ecosystem":"wren","package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d2/scans", env.scanner, "s2",
		`{"day":0,"packages":[{"ecosystem":"wren","package":"libx","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// A1 covers libz < 2.0.0; A-wd covers libz >= 2.0.0 (would poison 2.0.0, then gets withdrawn!).
	resp, b = env.req("POST", "/advisories", env.feed, "a1",
		`{"advisory_id":"A1","ecosystem":"wren","package":"libz","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":50,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "a-wd",
		`{"advisory_id":"AWD","ecosystem":"wren","package":"libz","ranges":[{"introduced":"2.0.0","fixed":null}],"severity":100,"likelihood":1000,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories/AWD/withdrawal", env.feed, "wd-awd", `{"day":0}`)
	env.mustStatus(resp, b, http.StatusOK)

	// A2 covers libx < 2.0.0.
	resp, b = env.req("POST", "/advisories", env.feed, "a2",
		`{"advisory_id":"A2","ecosystem":"wren","package":"libx","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":50,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Accept BOTH (d1, A1) until day 7 and (d2, A2) until day 0.
	resp, b = env.req("POST", "/acceptances", "tok-t1", "acc1",
		`{"deployment_id":"d1","advisory_id":"A1","until":7,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/acceptances", "tok-t1", "acc2",
		`{"deployment_id":"d2","advisory_id":"A2","until":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Day 0 plan: both exposures accepted on day 0 -> Rule 4 excludes accepted exposures -> empty plan!
	resp, b = env.req("POST", "/plans", env.ops, "p0", `{"day":0,"slots":10}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var pOut struct {
		Plan Plan `json:"plan"`
	}
	_ = json.Unmarshal(b, &pOut)
	if len(pOut.Plan.Upgrades) != 0 {
		t.Fatalf("expected 0 upgrades on day 0 when all exposures are accepted, got %+v", pOut.Plan.Upgrades)
	}

	// Day 7 plan: d2/A2 expired (until=0), d1/A1 still accepted (until=7) -> ONLY d2/libx upgraded!
	resp, b = env.req("POST", "/plans", env.ops, "p7", `{"day":7,"slots":10}`)
	env.mustStatus(resp, b, http.StatusCreated)
	_ = json.Unmarshal(b, &pOut)
	if len(pOut.Plan.Upgrades) != 1 || pOut.Plan.Upgrades[0].DeploymentID != "d2" || pOut.Plan.Upgrades[0].Package != "libx" {
		t.Fatalf("expected only d2/libx on day 7, got %+v", pOut.Plan.Upgrades)
	}

	// Simulate FAILED UPGRADE on d2 (no scan sent!) AND d1/A1 acceptance now expires after day 7.
	// Also amend A1 severity from 50 to 90 on day 14 so d1/A1 fix_by moves to 0+7=7 (overdue -> 5x weight > d2/A2)!
	resp, b = env.req("POST", "/advisories/A1/amendments", env.feed, "am14", `{"day":14,"severity":90}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Day 14 plan with slots=1: must pick d1/libz->2.0.0 (overdue after severity amendment, AWD withdrawn so clean)!
	resp, b = env.req("POST", "/plans", env.ops, "p14", `{"day":14,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	_ = json.Unmarshal(b, &pOut)
	if len(pOut.Plan.Upgrades) != 1 || pOut.Plan.Upgrades[0].DeploymentID != "d1" || pOut.Plan.Upgrades[0].Version != "2.0.0" {
		t.Fatalf("expected d1/libz->2.0.0 on day 14 (AWD withdrawn + A1 overdue), got %+v", pOut.Plan.Upgrades)
	}

	// Day 21 plan with slots=2 (both d1 and d2 still failed to upgrade!): BOTH d1 and d2 must be re-planned!
	resp, b = env.req("POST", "/plans", env.ops, "p21", `{"day":21,"slots":2}`)
	env.mustStatus(resp, b, http.StatusCreated)
	_ = json.Unmarshal(b, &pOut)
	if len(pOut.Plan.Upgrades) != 2 {
		t.Fatalf("expected failed upgrades re-planned on day 21 (2 upgrades), got %+v", pOut.Plan.Upgrades)
	}
}

// stage4StartingPolicy implements the exact Stage 4 starting policy:
// Stage 3 starting policy with every open exposure accepted on plan.day left off the list.
func stage4StartingPolicy(s *State, day Day, slots int) []Upgrade {
	if slots == 0 {
		return []Upgrade{}
	}
	// Filter accepted exposures into a temporary shallow state view for stage3StartingPolicy.
	filtered := *s
	filtered.Exposures = make(map[ExposureKey]*Exposure, len(s.Exposures))
	for k, e := range s.Exposures {
		if s.acceptedUntilOnDay(e.DeploymentID, e.AdvisoryID, day) != nil {
			continue
		}
		cp := *e
		cp.FixBy = s.exposureFixBy(e)
		filtered.Exposures[k] = &cp
	}
	return stage3StartingPolicy(&filtered, day, slots)
}

func TestStage4PlannerBeatsStartingPolicyOnQuarterLoss(t *testing.T) {
	buildSim := func() *State {
		st := newEmptyState()
		st.applyReset(&ResetData{
			Teams: []ResetTeam{{TeamID: "t1", Token: "tok-t1"}},
			Deployments: []ResetDeployment{
				{DeploymentID: "d1", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "d2", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "d3", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "d4", TeamID: "t1", Criticality: 4, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "d5", TeamID: "t1", Criticality: 5, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
			},
			FeedToken: "f", ScannerToken: "s", OpsToken: "o",
		})
		rels := []*ReleasePayload{
			{Ecosystem: "wren", Package: "libz", Version: "1.0.0", Day: NewDay(0)},
			{Ecosystem: "wren", Package: "libz", Version: "2.0.0", Day: NewDay(0)},
			{Ecosystem: "wren", Package: "api", Version: "1.0.0", Day: NewDay(0), Requires: []ReleaseRequirement{
				{Package: "libz", Range: Range{Introduced: nil, Fixed: strPtr("2.0.0")}},
			}},
			{Ecosystem: "wren", Package: "api", Version: "2.0.0", Day: NewDay(0), Requires: []ReleaseRequirement{
				{Package: "libz", Range: Range{Introduced: strPtr("2.0.0"), Fixed: nil}},
			}},
			{Ecosystem: "plain", Package: "solo", Version: "1.0.0", Day: NewDay(0)},
			{Ecosystem: "plain", Package: "solo", Version: "2.0.0", Day: NewDay(0)},
			{Ecosystem: "plain", Package: "accpkg", Version: "1.0.0", Day: NewDay(0)},
			{Ecosystem: "plain", Package: "accpkg", Version: "2.0.0", Day: NewDay(0)},
		}
		for _, r := range rels {
			_ = st.applyEvent(Event{Type: "release_published", ReleasePublished: r}, false)
		}
		for _, did := range []string{"d1", "d2", "d3"} {
			_ = st.applyEvent(Event{Type: "scan_reported", ScanReported: &ScanPayload{
				DeploymentID: did, Day: NewDay(0),
				Packages: []InstalledPackage{
					{Ecosystem: "wren", Package: "libz", Version: "1.0.0"},
					{Ecosystem: "wren", Package: "api", Version: "1.0.0"},
				},
			}}, false)
		}
		_ = st.applyEvent(Event{Type: "scan_reported", ScanReported: &ScanPayload{
			DeploymentID: "d4", Day: NewDay(0),
			Packages: []InstalledPackage{{Ecosystem: "plain", Package: "solo", Version: "1.0.0"}},
		}}, false)
		_ = st.applyEvent(Event{Type: "scan_reported", ScanReported: &ScanPayload{
			DeploymentID: "d5", Day: NewDay(0),
			Packages: []InstalledPackage{{Ecosystem: "plain", Package: "accpkg", Version: "1.0.0"}},
		}}, false)
		_ = st.applyEvent(Event{Type: "advisory_published", AdvisoryPublished: &AdvisoryPayload{
			AdvisoryID: "A-libz", Ecosystem: "wren", Package: "libz",
			Ranges: []Range{{Introduced: nil, Fixed: strPtr("2.0.0")}}, Severity: 80, Likelihood: 200, Day: NewDay(0),
		}}, false)
		_ = st.applyEvent(Event{Type: "advisory_published", AdvisoryPublished: &AdvisoryPayload{
			AdvisoryID: "A-solo", Ecosystem: "plain", Package: "solo",
			Ranges: []Range{{Introduced: nil, Fixed: strPtr("2.0.0")}}, Severity: 70, Likelihood: 100, Day: NewDay(0),
		}}, false)
		_ = st.applyEvent(Event{Type: "advisory_published", AdvisoryPublished: &AdvisoryPayload{
			AdvisoryID: "A-acc", Ecosystem: "plain", Package: "accpkg",
			Ranges: []Range{{Introduced: nil, Fixed: strPtr("2.0.0")}}, Severity: 95, Likelihood: 900, Day: NewDay(0),
		}}, false)
		// Accept d5/A-acc for days 0..13, freeze d1..d3 on days 1..13 so missing day 0 is costly!
		_ = st.applyEvent(Event{Type: "acceptance_created", AcceptanceCreated: &AcceptancePayload{
			DeploymentID: "d5", AdvisoryID: "A-acc", From: NewDay(0), Until: NewDay(13),
		}}, false)
		for _, did := range []string{"d1", "d2", "d3"} {
			_ = st.applyEvent(Event{Type: "freeze_created", FreezeCreated: &FreezePayload{
				DeploymentID: did, From: NewDay(1), Until: NewDay(13), Day: NewDay(0),
			}}, false)
		}
		return st
	}

	runSim := func(useOptimized bool) int64 {
		st := buildSim()
		var totalLoss int64
		for d := int64(0); d < 14; d++ {
			day := NewDay(d)
			var ups []Upgrade
			if useOptimized {
				ups = st.computePlan(day, 2)
			} else {
				ups = stage4StartingPolicy(st, day, 2)
			}
			if err := st.applyPlanCreated(&Plan{Day: day, Slots: 2, Upgrades: ups}, true); err != nil {
				t.Fatalf("day %d plan invalid: %v", d, err)
			}
			// Simulate applying upgrades (with d4 failing on day 0 to test failed-upgrade handling).
			byDep := make(map[string]map[PkgKey]string)
			for _, u := range ups {
				if d == 0 && u.DeploymentID == "d4" {
					continue // failed upgrade
				}
				if byDep[u.DeploymentID] == nil {
					byDep[u.DeploymentID] = make(map[PkgKey]string)
				}
				byDep[u.DeploymentID][PkgKey{Ecosystem: u.Ecosystem, Package: u.Package}] = u.Version
			}
			for depID, ch := range byDep {
				dep := st.Deployments[depID]
				pkgs := make([]InstalledPackage, 0, len(dep.Packages))
				for pk, ver := range dep.Packages {
					v := ver.Raw
					if nv, ok := ch[pk]; ok {
						v = nv
					}
					pkgs = append(pkgs, InstalledPackage{Ecosystem: pk.Ecosystem, Package: pk.Package, Version: v})
				}
				sort.Slice(pkgs, func(i, j int) bool {
					if pkgs[i].Ecosystem != pkgs[j].Ecosystem {
						return pkgs[i].Ecosystem < pkgs[j].Ecosystem
					}
					return pkgs[i].Package < pkgs[j].Package
				})
				_ = st.applyEvent(Event{Type: "scan_reported", ScanReported: &ScanPayload{
					DeploymentID: depID, Day: day, Packages: pkgs,
				}}, false)
			}
			totalLoss += st.computeSummaryOnDay(day).Risk
		}
		return totalLoss
	}

	optLoss := runSim(true)
	startLoss := runSim(false)
	t.Logf("Stage 4 quarter loss: optimized=%d, starting=%d", optLoss, startLoss)
	if optLoss >= startLoss {
		t.Fatalf("expected optimized loss (%d) < starting policy loss (%d)", optLoss, startLoss)
	}
}

func TestStage4ImportFromStage3RestartAndTamperRejection(t *testing.T) {
	// Build a genuine Stage 3 export document (schema: exposure-stage-3-v1, min_as_of_day: 0,
	// advisories WITHOUT amended_day/withdrawn_day, coordinated Stage 3 plan, plus a recorded refusal).
	advRespBytes := `{"advisory":{"advisory_id":"A1","ecosystem":"wren","package":"libz","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":80,"likelihood":500,"published_day":5,"exploited_day":null}}`
	planRespBytes := `{"plan":{"day":10,"slots":2,"upgrades":[{"deployment_id":"d1","ecosystem":"wren","package":"api","version":"2.0.0"},{"deployment_id":"d1","ecosystem":"wren","package":"libz","version":"2.0.0"}]}}`
	refusalRespBytes := `{"error":{"code":"stale_time","message":"day is older than highest accepted day"}}`

	makeS3Doc := func(minAsOf int, planJSON string) string {
		doc := map[string]any{
			"schema":        "exposure-stage-3-v1",
			"min_as_of_day": minAsOf,
			"events": []any{
				map[string]any{
					"type": "reset",
					"reset": map[string]any{
						"teams":         []any{map[string]any{"team_id": "t1", "token": "tok-t1"}},
						"deployments":   []any{map[string]any{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": []int{3}}},
						"feed_token":    "tok-feed",
						"scanner_token": "tok-scanner",
						"ops_token":     "tok-ops",
					},
				},
				map[string]any{
					"type": "release_published",
					"release_published": map[string]any{
						"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []any{},
					},
					"idempotency": map[string]any{
						"caller_id": "feed", "key": "s3-r1", "path": "/releases",
						"canonical_body": `{"day":0,"ecosystem":"wren","package":"libz","version":"1.0.0"}`,
						"status":         201,
						"response_json":  json.RawMessage(`{"release":{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0,"requires":[]}}`),
					},
				},
				map[string]any{
					"type": "release_published",
					"release_published": map[string]any{
						"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0, "requires": []any{},
					},
					"idempotency": map[string]any{
						"caller_id": "feed", "key": "s3-r2", "path": "/releases",
						"canonical_body": `{"day":0,"ecosystem":"wren","package":"libz","version":"2.0.0"}`,
						"status":         201,
						"response_json":  json.RawMessage(`{"release":{"ecosystem":"wren","package":"libz","version":"2.0.0","day":0,"requires":[]}}`),
					},
				},
				map[string]any{
					"type": "release_published",
					"release_published": map[string]any{
						"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
						"requires": []any{map[string]any{"package": "libz", "range": map[string]any{"introduced": nil, "fixed": "2.0.0"}}},
					},
					"idempotency": map[string]any{
						"caller_id": "feed", "key": "s3-r3", "path": "/releases",
						"canonical_body": `{"day":0,"ecosystem":"wren","package":"api","requires":[{"package":"libz","range":{"fixed":"2.0.0","introduced":null}}],"version":"1.0.0"}`,
						"status":         201,
						"response_json":  json.RawMessage(`{"release":{"ecosystem":"wren","package":"api","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":"2.0.0"}}]}}`),
					},
				},
				map[string]any{
					"type": "release_published",
					"release_published": map[string]any{
						"ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 0,
						"requires": []any{map[string]any{"package": "libz", "range": map[string]any{"introduced": "2.0.0", "fixed": nil}}},
					},
					"idempotency": map[string]any{
						"caller_id": "feed", "key": "s3-r4", "path": "/releases",
						"canonical_body": `{"day":0,"ecosystem":"wren","package":"api","requires":[{"package":"libz","range":{"fixed":null,"introduced":"2.0.0"}}],"version":"2.0.0"}`,
						"status":         201,
						"response_json":  json.RawMessage(`{"release":{"ecosystem":"wren","package":"api","version":"2.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"2.0.0","fixed":null}}]}}`),
					},
				},
				map[string]any{
					"type": "scan_reported",
					"scan_reported": map[string]any{
						"deployment_id": "d1", "day": 3,
						"packages": []any{
							map[string]any{"ecosystem": "wren", "package": "api", "version": "1.0.0"},
							map[string]any{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
						},
					},
					"idempotency": map[string]any{
						"caller_id": "scanner", "key": "s3-s1", "path": "/deployments/d1/scans",
						"canonical_body": `{"day":3,"packages":[{"ecosystem":"wren","package":"api","version":"1.0.0"},{"ecosystem":"wren","package":"libz","version":"1.0.0"}]}`,
						"status":         200,
						"response_json":  json.RawMessage(`{"deployment":{"deployment_id":"d1","team_id":"t1","criticality":5,"windows":[3],"packages":[{"ecosystem":"wren","package":"api","version":"1.0.0"},{"ecosystem":"wren","package":"libz","version":"1.0.0"}],"last_scan_day":3}}`),
					},
				},
				map[string]any{
					"type": "advisory_published",
					"advisory_published": map[string]any{
						"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
						"ranges":   []any{map[string]any{"introduced": nil, "fixed": "2.0.0"}},
						"severity": 80, "likelihood": 500, "day": 5,
					},
					"idempotency": map[string]any{
						"caller_id": "feed", "key": "s3-a1", "path": "/advisories",
						"canonical_body": `{"advisory_id":"A1","day":5,"ecosystem":"wren","likelihood":500,"package":"libz","ranges":[{"fixed":"2.0.0","introduced":null}],"severity":80}`,
						"status":         201,
						"response_json":  json.RawMessage(advRespBytes),
					},
				},
				map[string]any{
					"type": "idempotency_recorded",
					"idempotency": map[string]any{
						"caller_id": "feed", "key": "s3-ref1", "path": "/releases",
						"canonical_body": `{"day":4,"ecosystem":"wren","package":"libz","version":"3.0.0"}`,
						"status":         409,
						"response_json":  json.RawMessage(refusalRespBytes),
					},
				},
				map[string]any{
					"type": "plan_created",
					"plan_created": map[string]any{
						"day": 10, "slots": 2,
						"upgrades": []any{
							map[string]any{"deployment_id": "d1", "ecosystem": "wren", "package": "api", "version": "2.0.0"},
							map[string]any{"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "2.0.0"},
						},
					},
					"idempotency": map[string]any{
						"caller_id": "ops", "key": "s3-p10", "path": "/plans",
						"canonical_body": `{"day":10,"slots":2}`,
						"status":         201,
						"response_json":  json.RawMessage(planJSON),
					},
				},
			},
		}
		b, _ := json.Marshal(doc)
		return string(b)
	}

	env := newTestEnv(t)
	// Tampered min_as_of_day (5 instead of 0) and tampered plan response must both fail 422.
	resp, b := env.req("POST", "/_test/import", "", "", makeS3Doc(5, planRespBytes))
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	resp, b = env.req("POST", "/_test/import", "", "", makeS3Doc(0, `{"plan":{"day":10,"slots":2,"upgrades":[]}}`))
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// Valid Stage 3 import succeeds!
	resp, b = env.req("POST", "/_test/import", "", "", makeS3Doc(0, planRespBytes))
	env.mustStatus(resp, b, http.StatusNoContent)

	// Stage 3 min_as_of_day (0) is preserved -> as_of=5 works!
	resp, b = env.req("GET", "/exposures?as_of=5", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	// Stage 3 import sets min_known_day = min_scan_day = 10 -> known=9 is 422, known=10 is 200, scan day=9 is 409 stale_time!
	resp, b = env.req("GET", "/exposures?as_of=5&known=9", env.ops, "", "")
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	resp, b = env.req("GET", "/exposures?as_of=5&known=10", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s4-stale9",
		`{"day":9,"packages":[{"ecosystem":"wren","package":"api","version":"1.0.0"},{"ecosystem":"wren","package":"libz","version":"1.0.0"}]}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "stale_time")

	// Continue in Stage 4: amend A1 on day 12, accept (d1, A1) on day 12, flag exploited with since=6 on day 14, late scan on day 11!
	resp, amResp := env.req("POST", "/advisories/A1/amendments", env.feed, "s4-am12", `{"day":12,"severity":90}`)
	env.mustStatus(resp, amResp, http.StatusOK)
	resp, accResp := env.req("POST", "/acceptances", "tok-t1", "s4-acc12",
		`{"deployment_id":"d1","advisory_id":"A1","until":20,"day":12}`)
	env.mustStatus(resp, accResp, http.StatusCreated)
	resp, exResp := env.req("POST", "/advisories/A1/exploited", env.feed, "s4-ex14", `{"day":14,"since":6}`)
	env.mustStatus(resp, exResp, http.StatusOK)
	resp, lateResp := env.req("POST", "/deployments/d1/scans", env.scanner, "s4-late11",
		`{"day":11,"packages":[{"ecosystem":"wren","package":"api","version":"1.0.0"},{"ecosystem":"wren","package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, lateResp, http.StatusOK)

	checkReplays := func(target *testEnv, label string) {
		t.Helper()
		// Stage 3 advisory replay must NOT contain amended_day/withdrawn_day (byte-exact verbatim)!
		r, body := target.req("POST", "/advisories", target.feed, "s3-a1",
			`{"advisory_id":"A1","day":5,"ecosystem":"wren","likelihood":500,"package":"libz","ranges":[{"fixed":"2.0.0","introduced":null}],"severity":80}`)
		target.mustStatus(r, body, http.StatusCreated)
		if string(body) != advRespBytes {
			t.Fatalf("%s Stage 3 advisory replay drifted:\ngot:  %s\nwant: %s", label, string(body), advRespBytes)
		}
		r, body = target.req("POST", "/plans", target.ops, "s3-p10", `{"day":10,"slots":2}`)
		target.mustStatus(r, body, http.StatusCreated)
		if string(body) != planRespBytes {
			t.Fatalf("%s Stage 3 plan replay drifted: %s", label, string(body))
		}
		r, body = target.req("POST", "/releases", target.feed, "s3-ref1", `{"day":4,"ecosystem":"wren","package":"libz","version":"3.0.0"}`)
		target.mustStatus(r, body, http.StatusConflict)
		if string(body) != refusalRespBytes {
			t.Fatalf("%s Stage 3 refusal replay drifted: %s", label, string(body))
		}
		// Stage 4 replays verbatim too.
		r, body = target.req("POST", "/advisories/A1/amendments", target.feed, "s4-am12", `{"day":12,"severity":90}`)
		target.mustStatus(r, body, http.StatusOK)
		if !bytes.Equal(body, amResp) {
			t.Fatalf("%s Stage 4 amend replay drifted", label)
		}
		r, body = target.req("POST", "/acceptances", "tok-t1", "s4-acc12",
			`{"deployment_id":"d1","advisory_id":"A1","until":20,"day":12}`)
		target.mustStatus(r, body, http.StatusCreated)
		if !bytes.Equal(body, accResp) {
			t.Fatalf("%s Stage 4 acceptance replay drifted", label)
		}
		r, body = target.req("POST", "/advisories/A1/exploited", target.feed, "s4-ex14", `{"day":14,"since":6}`)
		target.mustStatus(r, body, http.StatusOK)
		if !bytes.Equal(body, exResp) {
			t.Fatalf("%s Stage 4 exploited replay drifted", label)
		}
		r, body = target.req("POST", "/deployments/d1/scans", target.scanner, "s4-late11",
			`{"day":11,"packages":[{"ecosystem":"wren","package":"api","version":"1.0.0"},{"ecosystem":"wren","package":"libz","version":"1.0.0"}]}`)
		target.mustStatus(r, body, http.StatusOK)
		if !bytes.Equal(body, lateResp) {
			t.Fatalf("%s Stage 4 late scan replay drifted", label)
		}
		// min_known_day = 10 still enforced!
		r, body = target.req("GET", "/exposures?as_of=5&known=9", target.ops, "", "")
		target.mustErrorCode(r, body, http.StatusUnprocessableEntity, "validation_failed")
	}

	checkReplays(env, "live")
	env.restart()
	checkReplays(env, "after restart")

	// Export Stage 4 document, verify header, test tampering, and re-import into fresh server.
	resp, s4Export := env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(resp, s4Export, http.StatusOK)
	if !strings.Contains(string(s4Export), `"schema":"exposure-stage-4-v1"`) ||
		!strings.Contains(string(s4Export), `"min_as_of_day":0`) ||
		!strings.Contains(string(s4Export), `"min_known_day":10`) {
		t.Fatalf("unexpected Stage 4 export header: %s", string(s4Export))
	}

	env2 := newTestEnv(t)
	tamperedKnown := strings.Replace(string(s4Export), `"min_known_day":10`, `"min_known_day":0`, 1)
	resp, b = env2.req("POST", "/_test/import", "", "", tamperedKnown)
	env2.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	resp, b = env2.req("POST", "/_test/import", "", "", string(s4Export))
	env2.mustStatus(resp, b, http.StatusNoContent)
	checkReplays(env2, "after s4 re-export/re-import")
}

func TestStage4Concurrency50InFlightWithAsOfAndKnown(t *testing.T) {
	env := newTestEnv(t)
	resp, b := env.req("POST", "/_test/reset", "", "", `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
			{"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]}
		],
		"feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops"
	}`)
	env.mustStatus(resp, b, http.StatusNoContent)

	resp, b = env.req("POST", "/releases", env.feed, "r1", `{"package":"p","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", env.feed, "r2", `{"package":"p","version":"2.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s1", `{"day":5,"packages":[{"package":"p","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories", env.feed, "a1",
		`{"advisory_id":"A1","package":"p","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":80,"likelihood":100,"day":5}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, "ex20", `{"day":20,"since":10}`)
	env.mustStatus(resp, b, http.StatusOK)

	const N = 50
	var wg sync.WaitGroup
	errCh := make(chan error, N)
	latencies := make([]time.Duration, N)

	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			start := time.Now()
			switch idx % 5 {
			case 0:
				r, body := env.req("GET", "/exposures?as_of=12&known=15", env.ops, "", "")
				if r.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("w%d exposures known=15: %d %s", idx, r.StatusCode, string(body))
					return
				}
				var er struct {
					Exposures []ExposureView `json:"exposures"`
				}
				if err := json.Unmarshal(body, &er); err != nil || len(er.Exposures) != 1 || er.Exposures[0].Exploited {
					errCh <- fmt.Errorf("w%d unexpected known=15 exposures: %s", idx, string(body))
					return
				}
			case 1:
				r, body := env.req("GET", "/summary?as_of=12&known=20", env.ops, "", "")
				if r.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("w%d summary known=20: %d %s", idx, r.StatusCode, string(body))
					return
				}
				var sv SummaryView
				if err := json.Unmarshal(body, &sv); err != nil || sv.ExploitedOpen != 1 {
					errCh <- fmt.Errorf("w%d unexpected known=20 summary: %s", idx, string(body))
					return
				}
			case 2:
				r, body := env.req("GET", "/deployments/d1?as_of=12", env.ops, "", "")
				if r.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("w%d dep as_of=12: %d %s", idx, r.StatusCode, string(body))
					return
				}
			case 3:
				r, body := env.req("POST", "/releases", env.feed, fmt.Sprintf("cr-%d", idx),
					fmt.Sprintf(`{"package":"aux-%d","version":"1.0.0","day":20}`, idx))
				if r.StatusCode != http.StatusCreated {
					errCh <- fmt.Errorf("w%d release: %d %s", idx, r.StatusCode, string(body))
					return
				}
			case 4:
				r, body := env.req("POST", "/deployments/d2/scans", env.scanner, fmt.Sprintf("cls-%d", idx),
					`{"day":10,"packages":[{"package":"p","version":"2.0.0"}]}`)
				if r.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("w%d late scan: %d %s", idx, r.StatusCode, string(body))
					return
				}
			}
			latencies[idx] = time.Since(start)
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	var maxLat time.Duration
	for _, d := range latencies {
		if d > maxLat {
			maxLat = d
		}
	}
	t.Logf("50-way Stage 4 as_of+known + late-scan concurrency max=%v", maxLat)
	if maxLat >= time.Second {
		t.Fatalf("Stage 4 concurrency exceeded 1s: %v", maxLat)
	}
}
