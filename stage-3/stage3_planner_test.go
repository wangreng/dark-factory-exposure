package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"testing"
	"time"
)

func strPtr(s string) *string { return &s }

func TestStage3SpecLibzApiWorkerCoordinatedExample(t *testing.T) {
	setup := func(t *testing.T) *testEnv {
		env := newTestEnv(t)
		resetBody := `{
			"teams": [{"team_id": "t1", "token": "tok-t1"}],
			"deployments": [
				{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [1]}
			],
			"feed_token": "tok-feed",
			"scanner_token": "tok-scanner",
			"ops_token": "tok-ops"
		}`
		resp, b := env.req("POST", "/_test/reset", "", "", resetBody)
		env.mustStatus(resp, b, http.StatusNoContent)

		rels := []string{
			`{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0}`,
			`{"ecosystem":"wren","package":"api","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":"1.1.0"}}]}`,
			`{"ecosystem":"wren","package":"worker","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":"1.1.0"}}]}`,
			`{"ecosystem":"wren","package":"libz","version":"1.1.0","day":0}`,
			`{"ecosystem":"wren","package":"libz","version":"2.0.0","day":0}`,
			`{"ecosystem":"wren","package":"api","version":"2.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.1.0","fixed":null}}]}`,
			`{"ecosystem":"wren","package":"worker","version":"2.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.1.0","fixed":"2.0.0"}}]}`,
		}
		for i, r := range rels {
			resp, b = env.req("POST", "/releases", env.feed, fmt.Sprintf("r-%d", i), r)
			env.mustStatus(resp, b, http.StatusCreated)
		}
		resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s1",
			`{"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.0.0"},{"ecosystem":"wren","package":"api","version":"1.0.0"},{"ecosystem":"wren","package":"worker","version":"1.0.0"}]}`)
		env.mustStatus(resp, b, http.StatusOK)
		resp, b = env.req("POST", "/advisories", env.feed, "a1",
			`{"advisory_id":"A1","ecosystem":"wren","package":"libz","severity":80,"likelihood":500,"ranges":[{"introduced":null,"fixed":"1.1.0"}],"day":1}`)
		env.mustStatus(resp, b, http.StatusCreated)
		return env
	}

	// Case 1: 3 slots -> must pick {api->2.0.0, libz->1.1.0, worker->2.0.0} (NOT libz->2.0.0).
	env3 := setup(t)
	resp, b := env3.req("POST", "/plans", env3.ops, "p3", `{"day":1,"slots":3}`)
	env3.mustStatus(resp, b, http.StatusCreated)
	var plan3 struct {
		Plan struct {
			Upgrades []Upgrade `json:"upgrades"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(b, &plan3); err != nil {
		t.Fatalf("unmarshal plan3: %v", err)
	}
	want := map[string]string{"api": "2.0.0", "libz": "1.1.0", "worker": "2.0.0"}
	if len(plan3.Plan.Upgrades) != len(want) {
		t.Fatalf("expected 3 coordinated upgrades, got %+v", plan3.Plan.Upgrades)
	}
	for _, u := range plan3.Plan.Upgrades {
		if want[u.Package] != u.Version {
			t.Fatalf("upgrade %+v != expected %s", u, want[u.Package])
		}
	}

	// Case 2: 2 slots -> no valid set fits, plan must be empty.
	env2 := setup(t)
	resp, b = env2.req("POST", "/plans", env2.ops, "p2", `{"day":1,"slots":2}`)
	env2.mustStatus(resp, b, http.StatusCreated)
	var plan2 struct {
		Plan struct {
			Upgrades []Upgrade `json:"upgrades"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(b, &plan2); err != nil {
		t.Fatalf("unmarshal plan2: %v", err)
	}
	if len(plan2.Plan.Upgrades) != 0 {
		t.Fatalf("expected 0 upgrades with 2 slots, got %+v", plan2.Plan.Upgrades)
	}
}

func TestStage3MultiHopChainCyclesDroppedAndMissing(t *testing.T) {
	env := newTestEnv(t)
	resetBody := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d-chain", "team_id": "t1", "criticality": 5, "windows": [1]},
			{"deployment_id": "d-cycle", "team_id": "t1", "criticality": 5, "windows": [1]},
			{"deployment_id": "d-drop",  "team_id": "t1", "criticality": 5, "windows": [1]},
			{"deployment_id": "d-miss",  "team_id": "t1", "criticality": 5, "windows": [1]},
			{"deployment_id": "d-unrel", "team_id": "t1", "criticality": 5, "windows": [1]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", resetBody)
	env.mustStatus(resp, b, http.StatusNoContent)

	rels := []string{
		`{"ecosystem":"plain","package":"a","version":"1.0.0","day":0}`,
		`{"ecosystem":"plain","package":"b","version":"1.0.0","day":0}`,
		`{"ecosystem":"plain","package":"c","version":"1.0.0","day":0}`,
		`{"ecosystem":"plain","package":"a","version":"2.0.0","day":0,"requires":[{"package":"b","range":{"introduced":"2.0.0","fixed":null}}]}`,
		`{"ecosystem":"plain","package":"b","version":"2.0.0","day":0,"requires":[{"package":"c","range":{"introduced":"2.0.0","fixed":null}}]}`,
		`{"ecosystem":"plain","package":"c","version":"2.0.0","day":0}`,

		`{"ecosystem":"heron","package":"cy1","version":"1.0","day":0,"requires":[{"package":"cy2","range":{"introduced":null,"fixed":"2.0"}}]}`,
		`{"ecosystem":"heron","package":"cy2","version":"1.0","day":0,"requires":[{"package":"cy1","range":{"introduced":null,"fixed":"2.0"}}]}`,
		`{"ecosystem":"heron","package":"cy1","version":"2.0","day":0,"requires":[{"package":"cy2","range":{"introduced":"2.0","fixed":null}}]}`,
		`{"ecosystem":"heron","package":"cy2","version":"2.0","day":0,"requires":[{"package":"cy1","range":{"introduced":"2.0","fixed":null}}]}`,

		`{"ecosystem":"crane","package":"dlib","version":"1.0","day":0}`,
		`{"ecosystem":"crane","package":"dlib","version":"2.0","day":0}`,
		`{"ecosystem":"crane","package":"dcli","version":"1.0","day":0,"requires":[{"package":"dlib","range":{"introduced":null,"fixed":"2.0"}}]}`,
		`{"ecosystem":"crane","package":"dcli","version":"2.0","day":0}`,

		`{"ecosystem":"wren","package":"miss","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"miss","version":"2.0.0","day":0,"requires":[{"package":"absent","range":{"introduced":"1.0.0","fixed":null}}]}`,

		`{"ecosystem":"wren","package":"badx","version":"1.0.0","day":0,"requires":[{"package":"bady","range":{"introduced":"2.0.0","fixed":null}}]}`,
		`{"ecosystem":"wren","package":"bady","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"okz","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"okz","version":"2.0.0","day":0}`,
	}
	for i, r := range rels {
		resp, b = env.req("POST", "/releases", env.feed, fmt.Sprintf("kr-%d", i), r)
		env.mustStatus(resp, b, http.StatusCreated)
	}

	scans := []struct {
		dep  string
		body string
	}{
		{"d-chain", `{"day":1,"packages":[{"ecosystem":"plain","package":"a","version":"1.0.0"},{"ecosystem":"plain","package":"b","version":"1.0.0"},{"ecosystem":"plain","package":"c","version":"1.0.0"}]}`},
		{"d-cycle", `{"day":1,"packages":[{"ecosystem":"heron","package":"cy1","version":"1.0"},{"ecosystem":"heron","package":"cy2","version":"1.0"}]}`},
		{"d-drop", `{"day":1,"packages":[{"ecosystem":"crane","package":"dlib","version":"1.0"},{"ecosystem":"crane","package":"dcli","version":"1.0"}]}`},
		{"d-miss", `{"day":1,"packages":[{"ecosystem":"wren","package":"miss","version":"1.0.0"}]}`},
		{"d-unrel", `{"day":1,"packages":[{"ecosystem":"wren","package":"badx","version":"1.0.0"},{"ecosystem":"wren","package":"bady","version":"1.0.0"},{"ecosystem":"wren","package":"okz","version":"1.0.0"}]}`},
	}
	for i, sc := range scans {
		resp, b = env.req("POST", "/deployments/"+sc.dep+"/scans", env.scanner, fmt.Sprintf("ks-%d", i), sc.body)
		env.mustStatus(resp, b, http.StatusOK)
	}

	advs := []string{
		`{"advisory_id":"AC","ecosystem":"plain","package":"a","severity":50,"likelihood":100,"ranges":[{"introduced":null,"fixed":"2.0.0"}],"day":1}`,
		`{"advisory_id":"AY","ecosystem":"heron","package":"cy1","severity":50,"likelihood":100,"ranges":[{"introduced":null,"fixed":"2.0"}],"day":1}`,
		`{"advisory_id":"AD","ecosystem":"crane","package":"dlib","severity":50,"likelihood":100,"ranges":[{"introduced":null,"fixed":"2.0"}],"day":1}`,
		`{"advisory_id":"AM","ecosystem":"wren","package":"miss","severity":100,"likelihood":1000,"ranges":[{"introduced":null,"fixed":"2.0.0"}],"day":1}`,
		`{"advisory_id":"AU","ecosystem":"wren","package":"okz","severity":50,"likelihood":100,"ranges":[{"introduced":null,"fixed":"2.0.0"}],"day":1}`,
	}
	for i, ad := range advs {
		resp, b = env.req("POST", "/advisories", env.feed, fmt.Sprintf("ka-%d", i), ad)
		env.mustStatus(resp, b, http.StatusCreated)
	}

	// Total needed slots: d-chain (3) + d-cycle (2) + d-drop (2) + d-unrel (1) = 8; d-miss cannot be upgraded at all.
	resp, b = env.req("POST", "/plans", env.ops, "k-plan", `{"day":1,"slots":20}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var out struct {
		Plan struct {
			Upgrades []Upgrade `json:"upgrades"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got := make(map[string]string)
	for _, u := range out.Plan.Upgrades {
		got[u.DeploymentID+"/"+u.Package] = u.Version
	}
	expected := map[string]string{
		"d-chain/a":   "2.0.0",
		"d-chain/b":   "2.0.0",
		"d-chain/c":   "2.0.0",
		"d-cycle/cy1": "2.0",
		"d-cycle/cy2": "2.0",
		"d-drop/dlib": "2.0",
		"d-drop/dcli": "2.0",
		"d-unrel/okz": "2.0.0",
	}
	if len(got) != len(expected) {
		t.Fatalf("got %d upgrades %v, want %d %v", len(got), got, len(expected), expected)
	}
	for k, v := range expected {
		if got[k] != v {
			t.Fatalf("upgrade %s = %q, want %q", k, got[k], v)
		}
	}
}

func TestStage3CoordinatedSharedSlotFleetAndBundling(t *testing.T) {
	env := newTestEnv(t)
	// 5 wren deployments share {libz->2.0.0, api->2.0.0} (2 shared slots total, total crit = 5*3 = 15, ROI = 7.5/slot).
	// 1 plain deployment has solo@1.0.0 -> 2.0.0 (1 slot, crit = 4, ROI = 4/slot).
	// With slots=2, planner MUST pick the 5-deployment coordinated wren bundle (10 upgrades in 2 slots) over solo!
	resetBody := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1]},
			{"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [1]},
			{"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [1]},
			{"deployment_id": "d4", "team_id": "t1", "criticality": 3, "windows": [1]},
			{"deployment_id": "d5", "team_id": "t1", "criticality": 3, "windows": [1]},
			{"deployment_id": "d6", "team_id": "t1", "criticality": 4, "windows": [1]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", resetBody)
	env.mustStatus(resp, b, http.StatusNoContent)

	rels := []string{
		`{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"libz","version":"2.0.0","day":0}`,
		`{"ecosystem":"wren","package":"api","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":"2.0.0"}}]}`,
		`{"ecosystem":"wren","package":"api","version":"2.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"2.0.0","fixed":null}}]}`,
		`{"ecosystem":"plain","package":"solo","version":"1.0.0","day":0}`,
		`{"ecosystem":"plain","package":"solo","version":"2.0.0","day":0}`,
	}
	for i, r := range rels {
		resp, b = env.req("POST", "/releases", env.feed, fmt.Sprintf("r-%d", i), r)
		env.mustStatus(resp, b, http.StatusCreated)
	}
	for i := 1; i <= 5; i++ {
		sc := `{"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.0.0"},{"ecosystem":"wren","package":"api","version":"1.0.0"}]}`
		resp, b = env.req("POST", fmt.Sprintf("/deployments/d%d/scans", i), env.scanner, fmt.Sprintf("ks-%d", i), sc)
		env.mustStatus(resp, b, http.StatusOK)
	}
	resp, b = env.req("POST", "/deployments/d6/scans", env.scanner, "ks-6",
		`{"day":1,"packages":[{"ecosystem":"plain","package":"solo","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	resp, b = env.req("POST", "/advisories", env.feed, "ka-1",
		`{"advisory_id":"A1","ecosystem":"wren","package":"libz","severity":60,"likelihood":200,"ranges":[{"introduced":null,"fixed":"2.0.0"}],"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "ka-2",
		`{"advisory_id":"A2","ecosystem":"plain","package":"solo","severity":60,"likelihood":200,"ranges":[{"introduced":null,"fixed":"2.0.0"}],"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)

	resp, b = env.req("POST", "/plans", env.ops, "kp-2", `{"day":1,"slots":2}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var out struct {
		Plan struct {
			Upgrades []Upgrade `json:"upgrades"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out.Plan.Upgrades) != 10 {
		t.Fatalf("expected all 10 coordinated wren upgrades (5 deps x 2 pkgs) in 2 shared slots, got %d: %+v", len(out.Plan.Upgrades), out.Plan.Upgrades)
	}
	for _, u := range out.Plan.Upgrades {
		if u.Ecosystem != "wren" || u.Version != "2.0.0" {
			t.Fatalf("unexpected upgrade %+v", u)
		}
	}
}

func TestStage3NegativeScoreCoordinatedFallbackAndHugeSlots(t *testing.T) {
	env := newTestEnv(t)
	// d1: libz@1.0.0 (sev 10 exposure) + api@1.0.0 (requires libz < 2.0.0).
	// api@2.0.0 requires libz >= 2.0.0, BUT api@2.0.0 introduces a sev 100 advisory!
	// So {libz->2.0.0, api->2.0.0} has negative netScore, yet Rule 4 requires taking it when slots >= 2.
	// d2: unsolvable dependency (missing pkg) tested with huge slots = 1000000000.
	resetBody := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [1]},
			{"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", resetBody)
	env.mustStatus(resp, b, http.StatusNoContent)

	rels := []string{
		`{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"libz","version":"2.0.0","day":0}`,
		`{"ecosystem":"wren","package":"api","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":"2.0.0"}}]}`,
		`{"ecosystem":"wren","package":"api","version":"2.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"2.0.0","fixed":null}}]}`,
		`{"ecosystem":"wren","package":"blocked","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"blocked","version":"2.0.0","day":0,"requires":[{"package":"missing","range":{"introduced":"1.0.0","fixed":null}}]}`,
	}
	for i, r := range rels {
		resp, b = env.req("POST", "/releases", env.feed, fmt.Sprintf("r-%d", i), r)
		env.mustStatus(resp, b, http.StatusCreated)
	}
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "ks1",
		`{"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.0.0"},{"ecosystem":"wren","package":"api","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d2/scans", env.scanner, "ks2",
		`{"day":1,"packages":[{"ecosystem":"wren","package":"blocked","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	resp, b = env.req("POST", "/advisories", env.feed, "ka1",
		`{"advisory_id":"A-minor","ecosystem":"wren","package":"libz","severity":10,"likelihood":0,"ranges":[{"introduced":null,"fixed":"2.0.0"}],"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "ka2",
		`{"advisory_id":"A-poison","ecosystem":"wren","package":"api","severity":100,"likelihood":1000,"ranges":[{"introduced":"2.0.0","fixed":null}],"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "ka3",
		`{"advisory_id":"A-blocked","ecosystem":"wren","package":"blocked","severity":90,"likelihood":500,"ranges":[{"introduced":null,"fixed":"2.0.0"}],"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)

	start := time.Now()
	resp, b = env.req("POST", "/plans", env.ops, "kp-huge", `{"day":1,"slots":1000}`)
	elapsed := time.Since(start)
	env.mustStatus(resp, b, http.StatusCreated)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("huge slots plan took too long: %v", elapsed)
	}
	var out struct {
		Plan struct {
			Upgrades []Upgrade `json:"upgrades"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out.Plan.Upgrades) != 2 {
		t.Fatalf("expected 2 fallback coordinated upgrades on d1, got %+v", out.Plan.Upgrades)
	}
}

// stage3StartingPolicy implements the exact starting policy from stage-3.md ("A starting policy")
// for quarter-loss comparison.
func stage3StartingPolicy(s *State, day Day, slots int) []Upgrade {
	if slots == 0 {
		return []Upgrade{}
	}
	dow := day.Mod7()

	type expEntry struct {
		exp *Exposure
		w   int64
	}
	var list []expEntry
	for _, exp := range s.Exposures {
		list = append(list, expEntry{exp: exp, w: s.exposureWeightOnDay(exp, day)})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].w != list[j].w {
			return list[i].w > list[j].w
		}
		if c := list[i].exp.FixBy.Cmp(list[j].exp.FixBy); c != 0 {
			return c < 0
		}
		if list[i].exp.DeploymentID != list[j].exp.DeploymentID {
			return list[i].exp.DeploymentID < list[j].exp.DeploymentID
		}
		if list[i].exp.Ecosystem != list[j].exp.Ecosystem {
			return list[i].exp.Ecosystem < list[j].exp.Ecosystem
		}
		if list[i].exp.Package != list[j].exp.Package {
			return list[i].exp.Package < list[j].exp.Package
		}
		return list[i].exp.AdvisoryID < list[j].exp.AdvisoryID
	})

	planned := make(map[string]map[PkgKey]EcoVersion)
	paid := make(map[sharedSlotKey]bool)
	slotsUsed := 0

	eligibleDep := func(dep *Deployment) bool {
		if dep.IsFrozenOn(day) {
			return false
		}
		for _, w := range dep.Windows {
			if w == dow {
				return true
			}
		}
		return false
	}

	extraCost := func(ups map[PkgKey]EcoVersion) int {
		c := 0
		for pk, v := range ups {
			if pk.Ecosystem == EcoPlain {
				c++
			} else {
				sk := sharedSlotKey{eco: pk.Ecosystem, pkg: pk.Package, canon: v.Canonical}
				if !paid[sk] {
					c++
				}
			}
		}
		return c
	}

	commitUps := func(depID string, ups map[PkgKey]EcoVersion) {
		if planned[depID] == nil {
			planned[depID] = make(map[PkgKey]EcoVersion)
		}
		for pk, v := range ups {
			planned[depID][pk] = v
			if pk.Ecosystem == EcoPlain {
				slotsUsed++
			} else {
				sk := sharedSlotKey{eco: pk.Ecosystem, pkg: pk.Package, canon: v.Canonical}
				if !paid[sk] {
					paid[sk] = true
					slotsUsed++
				}
			}
		}
	}

	for {
		added := false
		for _, item := range list {
			exp := item.exp
			dep := s.Deployments[exp.DeploymentID]
			if !eligibleDep(dep) {
				continue
			}
			pk := PkgKey{Ecosystem: exp.Ecosystem, Package: exp.Package}
			if planned[dep.DeploymentID] != nil {
				if _, already := planned[dep.DeploymentID][pk]; already {
					continue
				}
			}
			curVer := dep.Packages[pk]
			adv := s.Advisories[exp.AdvisoryID]
			for _, rr := range s.ReleaseList[pk] {
				if rr.Yanked || rr.Version.Compare(curVer) <= 0 || adv.Matches(rr.Version) {
					continue
				}
				cand := map[PkgKey]EcoVersion{pk: rr.Version}
				if slotsUsed+extraCost(cand) > slots {
					continue
				}
				merged := make(map[PkgKey]EcoVersion)
				for k, v := range planned[dep.DeploymentID] {
					merged[k] = v
				}
				merged[pk] = rr.Version
				if s.checkDeploymentUpgradesRule3(dep, merged) {
					commitUps(dep.DeploymentID, cand)
					added = true
					break
				}
			}
			if added {
				break
			}
		}
		if added {
			continue
		}

		for _, item := range list {
			exp := item.exp
			dep := s.Deployments[exp.DeploymentID]
			if !eligibleDep(dep) {
				continue
			}
			pk := PkgKey{Ecosystem: exp.Ecosystem, Package: exp.Package}
			if planned[dep.DeploymentID] != nil {
				if _, already := planned[dep.DeploymentID][pk]; already {
					continue
				}
			}
			curVer := dep.Packages[pk]
			adv := s.Advisories[exp.AdvisoryID]
			var bestSet map[PkgKey]EcoVersion
			var otherPkgs []PkgKey
			for opk := range dep.Packages {
				if opk.Ecosystem == exp.Ecosystem && opk != pk {
					if planned[dep.DeploymentID] == nil || planned[dep.DeploymentID][opk].Canonical == "" {
						otherPkgs = append(otherPkgs, opk)
					}
				}
			}
			sort.Slice(otherPkgs, func(i, j int) bool { return otherPkgs[i].Package < otherPkgs[j].Package })

			for _, rr := range s.ReleaseList[pk] {
				if rr.Yanked || rr.Version.Compare(curVer) <= 0 || adv.Matches(rr.Version) {
					continue
				}
				trySet := func(cand map[PkgKey]EcoVersion) {
					if bestSet != nil && len(cand) >= len(bestSet) {
						return
					}
					if slotsUsed+extraCost(cand) > slots {
						return
					}
					merged := make(map[PkgKey]EcoVersion)
					for k, v := range planned[dep.DeploymentID] {
						merged[k] = v
					}
					for k, v := range cand {
						merged[k] = v
					}
					if s.checkDeploymentUpgradesRule3(dep, merged) {
						cp := make(map[PkgKey]EcoVersion, len(cand))
						for k, v := range cand {
							cp[k] = v
						}
						bestSet = cp
					}
				}
				for _, opk1 := range otherPkgs {
					ov1 := dep.Packages[opk1]
					for _, r1 := range s.ReleaseList[opk1] {
						if r1.Yanked || r1.Version.Compare(ov1) <= 0 {
							continue
						}
						trySet(map[PkgKey]EcoVersion{pk: rr.Version, opk1: r1.Version})
					}
				}
			}
			if bestSet != nil {
				commitUps(dep.DeploymentID, bestSet)
				added = true
				break
			}
		}
		if !added {
			break
		}
	}

	var out []Upgrade
	for depID, ups := range planned {
		for pk, v := range ups {
			out = append(out, Upgrade{
				DeploymentID: depID,
				Ecosystem:    pk.Ecosystem,
				Package:      pk.Package,
				Version:      s.Releases[pk][v.Canonical].Raw,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeploymentID != out[j].DeploymentID {
			return out[i].DeploymentID < out[j].DeploymentID
		}
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		return out[i].Package < out[j].Package
	})
	return out
}

func TestStage3PlannerBeatsStartingPolicyOnQuarterLoss(t *testing.T) {
	// 14-day scenario combining:
	// - 4 wren deployments sharing coordinated {libz->2.0.0, api->2.0.0} (crit 3 each, frozen days 2..13)
	// - 1 plain deployment with high-crit solo exposure (crit 8, not frozen)
	// - 2 slots/day
	// Starting policy fixes solo first (1 slot) and cannot fit the 2-slot wren bundle in remaining 1 slot,
	// leaving all 4 wren deployments frozen & exposed for 12 days!
	// Our planner sees the 4-dep coordinated shared-slot bundle + upcoming freeze delta, fixes all 4 wren
	// deployments in 2 slots on day 1, then solo on day 2 — slashing quarter loss dramatically.
	buildState := func() *State {
		st := newEmptyState()
		st.applyReset(&ResetData{
			Teams: []ResetTeam{{TeamID: "t1", Token: "tt1"}},
			Deployments: []ResetDeployment{
				{DeploymentID: "w1", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "w2", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "w3", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "w4", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "p1", TeamID: "t1", Criticality: 8, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
			},
			FeedToken: "f", ScannerToken: "s", OpsToken: "o",
		})
		for _, rp := range []ReleasePayload{
			{Ecosystem: EcoWren, Package: "libz", Version: "1.0.0", Day: DayZero()},
			{Ecosystem: EcoWren, Package: "libz", Version: "2.0.0", Day: DayZero()},
			{Ecosystem: EcoWren, Package: "api", Version: "1.0.0", Day: DayZero(), Requires: []ReleaseRequirement{{Package: "libz", Range: Range{Fixed: strPtr("2.0.0")}}}},
			{Ecosystem: EcoWren, Package: "api", Version: "2.0.0", Day: DayZero(), Requires: []ReleaseRequirement{{Package: "libz", Range: Range{Introduced: strPtr("2.0.0")}}}},
			{Ecosystem: EcoPlain, Package: "solo", Version: "1.0.0", Day: DayZero()},
			{Ecosystem: EcoPlain, Package: "solo", Version: "2.0.0", Day: DayZero()},
		} {
			cp := rp
			if err := st.applyReleasePublished(&cp); err != nil {
				t.Fatalf("release %+v: %v", rp, err)
			}
		}
		for _, id := range []string{"w1", "w2", "w3", "w4"} {
			if err := st.applyScanReported(&ScanPayload{
				DeploymentID: id,
				Day:          NewDay(1),
				Packages: []InstalledPackage{
					{Ecosystem: EcoWren, Package: "libz", Version: "1.0.0"},
					{Ecosystem: EcoWren, Package: "api", Version: "1.0.0"},
				},
			}); err != nil {
				t.Fatalf("scan %s: %v", id, err)
			}
			if err := st.applyFreezeCreated(&FreezePayload{
				DeploymentID: id,
				From:         NewDay(2),
				Until:        NewDay(13),
				Day:          NewDay(1),
			}); err != nil {
				t.Fatalf("freeze %s: %v", id, err)
			}
		}
		if err := st.applyScanReported(&ScanPayload{
			DeploymentID: "p1",
			Day:          NewDay(1),
			Packages:     []InstalledPackage{{Ecosystem: EcoPlain, Package: "solo", Version: "1.0.0"}},
		}); err != nil {
			t.Fatalf("scan p1: %v", err)
		}
		if err := st.applyAdvisoryPublished(&AdvisoryPayload{
			AdvisoryID: "AW", Ecosystem: EcoWren, Package: "libz", Severity: 60, Likelihood: 200,
			Ranges: []Range{{Fixed: strPtr("2.0.0")}}, Day: NewDay(1),
		}); err != nil {
			t.Fatalf("adv AW: %v", err)
		}
		if err := st.applyAdvisoryPublished(&AdvisoryPayload{
			AdvisoryID: "AP", Ecosystem: EcoPlain, Package: "solo", Severity: 60, Likelihood: 200,
			Ranges: []Range{{Fixed: strPtr("2.0.0")}}, Day: NewDay(1),
		}); err != nil {
			t.Fatalf("adv AP: %v", err)
		}
		return st
	}

	simQuarter := func(policy func(*State, Day, int) []Upgrade) int64 {
		st := buildState()
		var totalLoss int64
		for d := int64(1); d <= 14; d++ {
			day := NewDay(d)
			ups := policy(st, day, 2)
			if err := st.applyPlanCreated(&Plan{Day: day, Slots: 2, Upgrades: ups}, true); err != nil {
				t.Fatalf("day %d plan failed rule verification: %v (ups=%+v)", d, err, ups)
			}
			byDep := make(map[string][]Upgrade)
			for _, u := range ups {
				byDep[u.DeploymentID] = append(byDep[u.DeploymentID], u)
			}
			for depID, list := range byDep {
				dep := st.Deployments[depID]
				pkgs := make([]InstalledPackage, 0, len(dep.Packages))
				upMap := make(map[PkgKey]string)
				for _, u := range list {
					upMap[PkgKey{Ecosystem: u.Ecosystem, Package: u.Package}] = u.Version
				}
				for pk, v := range dep.Packages {
					ver := v.Raw
					if nv, ok := upMap[pk]; ok {
						ver = nv
					}
					pkgs = append(pkgs, InstalledPackage{Ecosystem: pk.Ecosystem, Package: pk.Package, Version: ver})
				}
				if err := st.applyScanReported(&ScanPayload{DeploymentID: depID, Day: day, Packages: pkgs}); err != nil {
					t.Fatalf("apply scan day %d: %v", d, err)
				}
			}
			for _, exp := range st.Exposures {
				totalLoss += st.exposureWeightOnDay(exp, day)
			}
		}
		return totalLoss
	}

	optLoss := simQuarter(func(st *State, day Day, slots int) []Upgrade { return st.computePlan(day, slots) })
	startLoss := simQuarter(stage3StartingPolicy)
	t.Logf("Stage 3 quarter loss: optimized=%d, starting=%d", optLoss, startLoss)
	if optLoss >= startLoss {
		t.Fatalf("expected optimized loss (%d) < starting policy loss (%d)", optLoss, startLoss)
	}
}

func TestStage3PlanExportImportAndTamperRejection(t *testing.T) {
	env := newTestEnv(t)
	resetBody := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [1]}],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", resetBody)
	env.mustStatus(resp, b, http.StatusNoContent)

	for i, r := range []string{
		`{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"libz","version":"1.1.0","day":0}`,
		`{"ecosystem":"wren","package":"libz","version":"2.0.0","day":0}`,
		`{"ecosystem":"wren","package":"api","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":"1.1.0"}}]}`,
		`{"ecosystem":"wren","package":"api","version":"2.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.1.0","fixed":"2.0.0"}}]}`,
	} {
		resp, b = env.req("POST", "/releases", env.feed, fmt.Sprintf("r-%d", i), r)
		env.mustStatus(resp, b, http.StatusCreated)
	}
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "ks1",
		`{"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.0.0"},{"ecosystem":"wren","package":"api","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories", env.feed, "ka1",
		`{"advisory_id":"A1","ecosystem":"wren","package":"libz","severity":70,"likelihood":200,"ranges":[{"introduced":null,"fixed":"1.1.0"}],"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)

	respPlan, bPlan := env.req("POST", "/plans", env.ops, "kp1", `{"day":1,"slots":2}`)
	env.mustStatus(respPlan, bPlan, http.StatusCreated)

	respExp, bExp := env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(respExp, bExp, http.StatusOK)

	// Valid re-import on a fresh server succeeds and preserves exact plan idempotency bytes.
	env2 := newTestEnv(t)
	resp, b = env2.req("POST", "/_test/import", "", "", string(bExp))
	env2.mustStatus(resp, b, http.StatusNoContent)

	respRetry, bRetry := env2.req("POST", "/plans", env2.ops, "kp1", `{"day":1,"slots":2}`)
	env2.mustStatus(respRetry, bRetry, http.StatusCreated)
	if string(bRetry) != string(bPlan) {
		t.Fatalf("retry mismatch: got %s, want %s", string(bRetry), string(bPlan))
	}

	// Tamper with Stage 3 plan_created: change libz target to 2.0.0 (violates api@2.0.0 requires libz < 2.0.0!).
	var doc ExportDocument
	if err := json.Unmarshal(bExp, &doc); err != nil {
		t.Fatalf("unmarshal export: %v", err)
	}
	tampered := false
	for i := range doc.Events {
		if doc.Events[i].Type == "plan_created" && doc.Events[i].PlanCreated != nil {
			for j := range doc.Events[i].PlanCreated.Upgrades {
				if doc.Events[i].PlanCreated.Upgrades[j].Package == "libz" {
					doc.Events[i].PlanCreated.Upgrades[j].Version = "2.0.0"
					tampered = true
				}
			}
			rawPlan, _ := json.Marshal(struct {
				Plan *Plan `json:"plan"`
			}{Plan: doc.Events[i].PlanCreated})
			doc.Events[i].Idempotency.ResponseJSON = rawPlan
		}
	}
	if !tampered {
		t.Fatalf("did not find plan_created event to tamper")
	}
	tamperedBytes, _ := json.Marshal(doc)
	resp, b = env2.req("POST", "/_test/import", "", "", string(tamperedBytes))
	env2.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
}

func TestStage3Concurrency50InFlightWithAsOf(t *testing.T) {
	env := newTestEnv(t)
	resetBody := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0,1,2,3,4,5,6]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", resetBody)
	env.mustStatus(resp, b, http.StatusNoContent)

	for i, r := range []string{
		`{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"libz","version":"1.1.0","day":0}`,
		`{"ecosystem":"wren","package":"api","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":"1.1.0"}}]}`,
		`{"ecosystem":"wren","package":"api","version":"2.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.1.0","fixed":null}}]}`,
	} {
		resp, b = env.req("POST", "/releases", env.feed, fmt.Sprintf("r-%d", i), r)
		env.mustStatus(resp, b, http.StatusCreated)
	}
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "ks-d1",
		`{"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.0.0"},{"ecosystem":"wren","package":"api","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories", env.feed, "ka-d1",
		`{"advisory_id":"A1","ecosystem":"wren","package":"libz","severity":80,"likelihood":500,"ranges":[{"introduced":null,"fixed":"1.1.0"}],"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "ks-d5",
		`{"day":5,"packages":[{"ecosystem":"wren","package":"libz","version":"1.1.0"},{"ecosystem":"wren","package":"api","version":"2.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	const workers = 50
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	latencies := make([]time.Duration, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			start := time.Now()
			switch idx % 5 {
			case 0:
				rr, body := env.req("GET", "/exposures?as_of=1", env.ops, "", "")
				if rr.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("worker %d exposures?as_of=1: %d %s", idx, rr.StatusCode, string(body))
					return
				}
				var res struct {
					Exposures []struct {
						Via []string `json:"via"`
					} `json:"exposures"`
				}
				if err := json.Unmarshal(body, &res); err != nil || len(res.Exposures) != 1 || len(res.Exposures[0].Via) != 1 || res.Exposures[0].Via[0] != "api" {
					errCh <- fmt.Errorf("worker %d exposures?as_of=1 bad body: %s", idx, string(body))
					return
				}
			case 1:
				rr, body := env.req("GET", "/summary?as_of=1", env.ops, "", "")
				if rr.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("worker %d summary?as_of=1: %d %s", idx, rr.StatusCode, string(body))
					return
				}
				var res struct {
					Day           int `json:"day"`
					OpenExposures int `json:"open_exposures"`
				}
				if err := json.Unmarshal(body, &res); err != nil || res.Day != 1 || res.OpenExposures != 1 {
					errCh <- fmt.Errorf("worker %d summary?as_of=1 bad body: %s", idx, string(body))
					return
				}
			case 2:
				rr, body := env.req("GET", "/deployments/d1?as_of=5", env.ops, "", "")
				if rr.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("worker %d deployments?as_of=5: %d %s", idx, rr.StatusCode, string(body))
					return
				}
				var res struct {
					Deployment struct {
						LastScanDay *int `json:"last_scan_day"`
					} `json:"deployment"`
				}
				if err := json.Unmarshal(body, &res); err != nil || res.Deployment.LastScanDay == nil || *res.Deployment.LastScanDay != 5 {
					errCh <- fmt.Errorf("worker %d deployments?as_of=5 bad body: %s", idx, string(body))
					return
				}
			case 3:
				rr, body := env.req("POST", "/releases", env.feed, fmt.Sprintf("krel-%d", idx),
					fmt.Sprintf(`{"ecosystem":"wren","package":"extra-%d","version":"1.0.0","day":5,"requires":[{"package":"libz","range":{"introduced":"1.0.0","fixed":null}}]}`, idx))
				if rr.StatusCode != http.StatusCreated {
					errCh <- fmt.Errorf("worker %d release: %d %s", idx, rr.StatusCode, string(body))
					return
				}
			case 4:
				rr, body := env.req("GET", "/summary?as_of=5", env.ops, "", "")
				if rr.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("worker %d summary?as_of=5: %d %s", idx, rr.StatusCode, string(body))
					return
				}
				var res struct {
					Day           int `json:"day"`
					OpenExposures int `json:"open_exposures"`
				}
				if err := json.Unmarshal(body, &res); err != nil || res.Day != 5 || res.OpenExposures != 0 {
					errCh <- fmt.Errorf("worker %d summary?as_of=5 bad body: %s", idx, string(body))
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
	t.Logf("50-way Stage 3 as_of + mutation concurrency max=%v", maxLat)
	if maxLat > time.Second {
		t.Fatalf("concurrency latency exceeded 1s: %v", maxLat)
	}
}
