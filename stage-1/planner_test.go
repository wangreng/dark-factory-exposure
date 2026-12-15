package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestPlannerRules3And4AndFallback(t *testing.T) {
	env := newTestEnv(t)
	body := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d_in",  "team_id": "t1", "criticality": 3, "windows": [0]},
			{"deployment_id": "d_out", "team_id": "t1", "criticality": 5, "windows": [1]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", body)
	env.mustStatus(resp, b, http.StatusNoContent)

	// Releases
	for _, rv := range [][2]string{
		{"pkg-pos", "1.0.0"}, {"pkg-pos", "1.1.0"},
		{"pkg-zero", "1.0.0"}, {"pkg-zero", "1.1.0"},
		{"pkg-neg", "1.0.0"}, {"pkg-neg", "1.1.0"},
		{"pkg-nofix", "1.0.0"},
	} {
		resp, b = env.req("POST", "/releases", env.feed, "r-"+rv[0]+"-"+rv[1],
			fmt.Sprintf(`{"package":%q,"version":%q,"day":0}`, rv[0], rv[1]))
		env.mustStatus(resp, b, http.StatusCreated)
	}

	// Advisories:
	// - pkg-pos: sev 50 on [1.0.0, 1.1.0) -> positive net score
	// - pkg-zero: sev 0 on [1.0.0, 1.1.0) -> zero net score, still closes 1 exposure
	// - pkg-neg: A_neg_old sev 10 on [1.0.0, 1.1.0), A_neg_new sev 90 on [1.1.0, null) -> negative net score, still closes A_neg_old
	// - pkg-nofix: sev 95 on [1.0.0, null) -> no newer version fixes it
	advs := []string{
		`{"advisory_id":"A_pos","package":"pkg-pos","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":50,"likelihood":100,"day":0}`,
		`{"advisory_id":"A_zero","package":"pkg-zero","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":0,"likelihood":0,"day":0}`,
		`{"advisory_id":"A_neg_old","package":"pkg-neg","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":10,"likelihood":0,"day":0}`,
		`{"advisory_id":"A_neg_new","package":"pkg-neg","ranges":[{"introduced":"1.1.0","fixed":null}],"severity":90,"likelihood":0,"day":0}`,
		`{"advisory_id":"A_nofix","package":"pkg-nofix","ranges":[{"introduced":"1.0.0","fixed":null}],"severity":95,"likelihood":500,"day":0}`,
	}
	for i, a := range advs {
		resp, b = env.req("POST", "/advisories", env.feed, fmt.Sprintf("a%d", i), a)
		env.mustStatus(resp, b, http.StatusCreated)
	}

	// Scan both deployments with all 4 packages at 1.0.0
	scanBody := `{"day":0,"packages":[
		{"package":"pkg-pos","version":"1.0.0"},
		{"package":"pkg-zero","version":"1.0.0"},
		{"package":"pkg-neg","version":"1.0.0"},
		{"package":"pkg-nofix","version":"1.0.0"}
	]}`
	resp, b = env.req("POST", "/deployments/d_in/scans", env.scanner, "sd1", scanBody)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d_out/scans", env.scanner, "sd2", scanBody)
	env.mustStatus(resp, b, http.StatusOK)

	// Day 0 with slots=0 -> empty upgrades, and already_planned on retry with new key
	resp, b = env.req("POST", "/plans", env.ops, "p0", `{"day":0,"slots":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"upgrades":[]`) {
		t.Fatalf("expected empty upgrades for slots=0, got %s", string(b))
	}
	resp, b = env.req("POST", "/plans", env.ops, "p0-dup", `{"day":0,"slots":2}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "already_planned")

	// Day 7 (dow=0, only d_in is in window) with slots=1 -> must pick pkg-pos
	resp, b = env.req("POST", "/plans", env.ops, "p7", `{"day":7,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var pr struct {
		Plan Plan `json:"plan"`
	}
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 1 || pr.Plan.Upgrades[0].DeploymentID != "d_in" || pr.Plan.Upgrades[0].Package != "pkg-pos" {
		t.Fatalf("expected d_in/pkg-pos first, got %+v", pr.Plan.Upgrades)
	}

	// Day 14 (dow=0) with slots=5 -> rule 4 requires all 3 exposure-closing upgrades (pkg-pos, pkg-zero, pkg-neg in that order), NOT pkg-nofix and NOT d_out
	resp, b = env.req("POST", "/plans", env.ops, "p14", `{"day":14,"slots":5}`)
	env.mustStatus(resp, b, http.StatusCreated)
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 3 {
		t.Fatalf("expected exactly 3 upgrades (pos, zero, neg), got %+v", pr.Plan.Upgrades)
	}
	gotPkgs := []string{pr.Plan.Upgrades[0].Package, pr.Plan.Upgrades[1].Package, pr.Plan.Upgrades[2].Package}
	if gotPkgs[0] != "pkg-pos" || gotPkgs[1] != "pkg-zero" || gotPkgs[2] != "pkg-neg" {
		t.Fatalf("expected order [pkg-pos pkg-zero pkg-neg], got %v", gotPkgs)
	}
}

func TestPlannerMultiAdvisoryBundlingAndRegressionAvoidance(t *testing.T) {
	env := newTestEnv(t)
	body := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
			{"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", body)
	env.mustStatus(resp, b, http.StatusNoContent)

	for _, rv := range [][2]string{
		{"lib-multi", "1.0.0"}, {"lib-multi", "1.1.0"}, {"lib-multi", "1.2.0"}, {"lib-multi", "2.0.0"},
		{"lib-single", "1.0.0"}, {"lib-single", "1.1.0"},
	} {
		resp, b = env.req("POST", "/releases", env.feed, "r-"+rv[0]+"-"+rv[1],
			fmt.Sprintf(`{"package":%q,"version":%q,"day":0}`, rv[0], rv[1]))
		env.mustStatus(resp, b, http.StatusCreated)
	}

	// lib-multi@1.0.0 has TWO sev-60 advisories (A1 fixed at 1.1.0, A2 fixed at 2.0.0),
	// AND a regression A3 (sev 95) on [1.1.0, 1.2.0).
	// lib-single@1.0.0 has ONE sev-80 advisory fixed at 1.1.0.
	// Single-slot plan should pick d1/lib-multi -> 2.0.0 (closing 60+60=120 > 80, skipping 1.1.0 regression and 1.2.0 partial fix)!
	for i, a := range []string{
		`{"advisory_id":"M1","package":"lib-multi","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":60,"likelihood":0,"day":0}`,
		`{"advisory_id":"M2","package":"lib-multi","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":60,"likelihood":0,"day":0}`,
		`{"advisory_id":"M3_reg","package":"lib-multi","ranges":[{"introduced":"1.1.0","fixed":"1.2.0"}],"severity":95,"likelihood":0,"day":0}`,
		`{"advisory_id":"S1","package":"lib-single","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":80,"likelihood":0,"day":0}`,
	} {
		resp, b = env.req("POST", "/advisories", env.feed, fmt.Sprintf("a%d", i), a)
		env.mustStatus(resp, b, http.StatusCreated)
	}

	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s1",
		`{"day":0,"packages":[{"package":"lib-multi","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d2/scans", env.scanner, "s2",
		`{"day":0,"packages":[{"package":"lib-single","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	resp, b = env.req("POST", "/plans", env.ops, "p0", `{"day":0,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var pr struct {
		Plan Plan `json:"plan"`
	}
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 1 || pr.Plan.Upgrades[0].DeploymentID != "d1" ||
		pr.Plan.Upgrades[0].Package != "lib-multi" || pr.Plan.Upgrades[0].Version != "2.0.0" {
		t.Fatalf("expected bundled clean upgrade d1/lib-multi@2.0.0, got %+v", pr.Plan.Upgrades)
	}
}

func TestPlannerWindowGapOverdueCliffAndLikelihood(t *testing.T) {
	// 1. Window gap test: d_rare (windows [0], delta=7) vs d_daily (windows [0..6], delta=1)
	env := newTestEnv(t)
	body := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d_daily", "team_id": "t1", "criticality": 3, "windows": [0,1,2,3,4,5,6]},
			{"deployment_id": "d_rare",  "team_id": "t1", "criticality": 3, "windows": [0]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", body)
	env.mustStatus(resp, b, http.StatusNoContent)

	resp, b = env.req("POST", "/releases", env.feed, "r1", `{"package":"libz","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", env.feed, "r2", `{"package":"libz","version":"1.1.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "a1",
		`{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":75,"likelihood":100,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d_daily/scans", env.scanner, "s1", `{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d_rare/scans", env.scanner, "s2", `{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Even though d_daily sorts lexicographically before d_rare, d_rare has delta=7 vs delta=1 -> picks d_rare!
	resp, b = env.req("POST", "/plans", env.ops, "p0", `{"day":0,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var pr struct {
		Plan Plan `json:"plan"`
	}
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 1 || pr.Plan.Upgrades[0].DeploymentID != "d_rare" {
		t.Fatalf("expected window-scarce d_rare first, got %+v", pr.Plan.Upgrades)
	}

	// 2. Overdue cliff + likelihood test
	body2 := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d_a_fresh", "team_id": "t1", "criticality": 3, "windows": [0]},
			{"deployment_id": "d_b_cliff", "team_id": "t1", "criticality": 3, "windows": [0]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b = env.req("POST", "/_test/reset", "", "", body2)
	env.mustStatus(resp, b, http.StatusNoContent)
	for _, rv := range [][2]string{{"p1", "1.0.0"}, {"p1", "1.1.0"}, {"p2", "1.0.0"}, {"p2", "1.1.0"}} {
		resp, b = env.req("POST", "/releases", env.feed, "r2-"+rv[0]+"-"+rv[1],
			fmt.Sprintf(`{"package":%q,"version":%q,"day":0}`, rv[0], rv[1]))
		env.mustStatus(resp, b, http.StatusCreated)
	}
	// A_sev90: SLA +7. Open on d_b_cliff on day 2 (fix_by=9). Open on d_a_fresh on day 7 (fix_by=14).
	// On day 7 (delta=7, days 7..13), d_b_cliff crosses overdue on days 10,11,12,13 (4 days at 5x!), while d_a_fresh is 1x all 7 days!
	resp, b = env.req("POST", "/advisories", env.feed, "ac1",
		`{"advisory_id":"AC1","package":"p1","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":90,"likelihood":0,"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d_b_cliff/scans", env.scanner, "sc1", `{"day":2,"packages":[{"package":"p1","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d_a_fresh/scans", env.scanner, "sc2", `{"day":7,"packages":[{"package":"p1","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	resp, b = env.req("POST", "/plans", env.ops, "p7-cliff", `{"day":7,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 1 || pr.Plan.Upgrades[0].DeploymentID != "d_b_cliff" {
		t.Fatalf("expected overdue-cliff d_b_cliff first, got %+v", pr.Plan.Upgrades)
	}
}

func computeBaselinePlan(s *State, day Day, slots int) []Upgrade {
	if slots == 0 {
		return []Upgrade{}
	}
	dow := day.Mod7()
	type cand struct {
		exp *Exposure
		w   int64
		ver Version
	}
	var cands []cand
	for _, exp := range s.Exposures {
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
		curVer := dep.Packages[exp.Package]
		adv := s.Advisories[exp.AdvisoryID]
		for _, v := range s.ReleaseVersions[exp.Package] {
			if v.Compare(curVer) > 0 && !adv.Matches(v) {
				cands = append(cands, cand{exp: exp, w: s.exposureWeightOnDay(exp, day), ver: v})
				break
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].w != cands[j].w {
			return cands[i].w > cands[j].w
		}
		if cands[i].exp.DeploymentID != cands[j].exp.DeploymentID {
			return cands[i].exp.DeploymentID < cands[j].exp.DeploymentID
		}
		return cands[i].exp.AdvisoryID < cands[j].exp.AdvisoryID
	})
	seen := map[string]bool{}
	out := []Upgrade{}
	for _, c := range cands {
		if len(out) >= slots {
			break
		}
		k := c.exp.DeploymentID + "\x00" + c.exp.Package
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, Upgrade{DeploymentID: c.exp.DeploymentID, Package: c.exp.Package, Version: c.ver.String()})
	}
	return out
}

func TestPlannerBeatsBaselineOnQuarterLoss(t *testing.T) {
	simQuarter := func(useOptimized bool) int64 {
		st := newEmptyState()
		rd := &ResetData{
			Teams: []ResetTeam{{TeamID: "t1", Token: "tt1"}},
			Deployments: []ResetDeployment{
				{DeploymentID: "d_daily", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "d_weekly", TeamID: "t1", Criticality: 3, Windows: []int{0}},
				{DeploymentID: "d_bundle", TeamID: "t1", Criticality: 3, Windows: []int{0, 3}},
			},
			FeedToken: "f", ScannerToken: "s", OpsToken: "o",
		}
		st.applyReset(rd)

		for _, rv := range [][2]string{
			{"liba", "1.0.0"}, {"liba", "1.1.0"}, {"liba", "1.2.0"},
			{"libb", "1.0.0"}, {"libb", "1.1.0"},
		} {
			_ = st.applyReleasePublished(&ReleasePayload{Package: rv[0], Version: rv[1], Day: DayZero()})
		}
		v10, v11, v12 := "1.0.0", "1.1.0", "1.2.0"
		_ = st.applyAdvisoryPublished(&AdvisoryPayload{
			AdvisoryID: "A1", Package: "liba",
			Ranges: []Range{{Introduced: &v10, Fixed: &v11}}, Severity: 60, Likelihood: 400, Day: DayZero(),
		})
		_ = st.applyAdvisoryPublished(&AdvisoryPayload{
			AdvisoryID: "A2", Package: "liba",
			Ranges: []Range{{Introduced: &v10, Fixed: &v12}}, Severity: 55, Likelihood: 400, Day: DayZero(),
		})
		_ = st.applyAdvisoryPublished(&AdvisoryPayload{
			AdvisoryID: "B1", Package: "libb",
			Ranges: []Range{{Introduced: &v10, Fixed: &v11}}, Severity: 75, Likelihood: 50, Day: DayZero(),
		})

		_ = st.applyScanReported(&ScanPayload{DeploymentID: "d_daily", Day: DayZero(), Packages: []InstalledPackage{{Package: "libb", Version: "1.0.0"}}})
		_ = st.applyScanReported(&ScanPayload{DeploymentID: "d_weekly", Day: DayZero(), Packages: []InstalledPackage{{Package: "libb", Version: "1.0.0"}}})
		_ = st.applyScanReported(&ScanPayload{DeploymentID: "d_bundle", Day: DayZero(), Packages: []InstalledPackage{{Package: "liba", Version: "1.0.0"}}})

		var totalLoss int64
		for d := int64(0); d < 28; d++ {
			day := NewDay(d)
			if d == 2 {
				_ = st.applyAdvisoryExploited(&AdvisoryExploitedPayload{AdvisoryID: "A2", Day: day})
			}
			var ups []Upgrade
			if useOptimized {
				ups = st.computePlan(day, 1)
			} else {
				ups = computeBaselinePlan(st, day, 1)
			}
			_ = st.applyPlanCreated(&Plan{Day: day, Slots: 1, Upgrades: ups}, true)
			// Carry out upgrades via scan on the same day
			byDep := map[string][]Upgrade{}
			for _, u := range ups {
				byDep[u.DeploymentID] = append(byDep[u.DeploymentID], u)
			}
			for depID, depUps := range byDep {
				dep := st.Deployments[depID]
				pkgs := map[string]string{}
				for k, v := range dep.Packages {
					pkgs[k] = v.String()
				}
				for _, u := range depUps {
					pkgs[u.Package] = u.Version
				}
				list := make([]InstalledPackage, 0, len(pkgs))
				for k, v := range pkgs {
					list = append(list, InstalledPackage{Package: k, Version: v})
				}
				_ = st.applyScanReported(&ScanPayload{DeploymentID: depID, Day: day, Packages: list})
			}
			totalLoss += st.computeSummary().Risk
		}
		return totalLoss
	}

	optLoss := simQuarter(true)
	baseLoss := simQuarter(false)
	t.Logf("Quarter loss: optimized=%d, baseline=%d", optLoss, baseLoss)
	if optLoss >= baseLoss {
		t.Fatalf("expected optimized planner loss (%d) < baseline loss (%d)", optLoss, baseLoss)
	}
}

func TestConcurrency50InFlight(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Seed initial releases & advisory
	resp, b := env.req("POST", "/releases", env.feed, "seed-r1", `{"package":"libz","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "seed-a1",
		`{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":80,"likelihood":200,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "seed-s1",
		`{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	const workers = 50
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	latencies := make([]time.Duration, workers)

	// Start barrier so all 50 requests hit the server simultaneously
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			t0 := time.Now()
			var r *http.Request
			switch id % 5 {
			case 0:
				// Unique release on day 1
				body := fmt.Sprintf(`{"package":"pkg-%d","version":"1.0.0","day":1}`, id)
				r, _ = http.NewRequest("POST", env.ts.URL+"/releases", strings.NewReader(body))
				r.Header.Set("Authorization", "Bearer "+env.feed)
				r.Header.Set("Idempotency-Key", fmt.Sprintf("conc-rel-%d", id))
			case 1:
				// Concurrent identical idempotent retry of seed-r1
				r, _ = http.NewRequest("POST", env.ts.URL+"/releases", strings.NewReader(`{"package":"libz","version":"1.0.0","day":0}`))
				r.Header.Set("Authorization", "Bearer "+env.feed)
				r.Header.Set("Idempotency-Key", "seed-r1")
			case 2:
				// GET /exposures
				r, _ = http.NewRequest("GET", env.ts.URL+"/exposures", nil)
				r.Header.Set("Authorization", "Bearer "+env.ops)
			case 3:
				// GET /summary
				r, _ = http.NewRequest("GET", env.ts.URL+"/summary", nil)
				r.Header.Set("Authorization", "Bearer "+env.ops)
			case 4:
				// GET /deployments/d1
				r, _ = http.NewRequest("GET", env.ts.URL+"/deployments/d1", nil)
				r.Header.Set("Authorization", "Bearer "+env.t1)
			}
			resp, err := http.DefaultClient.Do(r)
			latencies[id] = time.Since(t0)
			if err != nil {
				errs <- fmt.Errorf("worker %d: %w", id, err)
				return
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
				errs <- fmt.Errorf("worker %d unexpected status %d: %s", id, resp.StatusCode, string(bodyBytes))
			}
		}(i)
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	maxLat := latencies[len(latencies)-1]
	t.Logf("50-way concurrent requests: p50=%v p99=%v max=%v", latencies[25], latencies[49], maxLat)
	if maxLat > time.Second {
		t.Fatalf("50-way concurrent max latency %v exceeded 1s budget", maxLat)
	}
}

func TestSIGKILLProcessPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "exposure-bin")
	dataDir := filepath.Join(tmpDir, "data")

	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// Find free TCP port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := fmt.Sprintf("%d", ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	baseURL := "http://127.0.0.1:" + port

	startProc := func() *exec.Cmd {
		cmd := exec.Command(binPath)
		cmd.Env = append(os.Environ(), "PORT="+port, "DATA_DIR="+dataDir)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start binary: %v", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := http.Get(baseURL + "/health")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return cmd
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		t.Fatalf("server did not become healthy on port %s", port)
		return nil
	}

	doReq := func(method, path, token, key, body string) (int, string) {
		r, _ := http.NewRequest(method, baseURL+path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatalf("request %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	proc := startProc()
	defer func() {
		if proc != nil && proc.Process != nil {
			_ = proc.Process.Kill()
			_, _ = proc.Process.Wait()
		}
	}()

	code, body := doReq("POST", "/_test/reset", "", "", `{"teams":[{"team_id":"t1","token":"tt1"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":4,"windows":[0,3]}],"feed_token":"ft","scanner_token":"st","ops_token":"ot"}`)
	if code != 204 {
		t.Fatalf("reset status %d: %s", code, body)
	}
	code, body = doReq("POST", "/releases", "ft", "k1", `{"package":"libz","version":"1.0.0","day":1}`)
	if code != 201 {
		t.Fatalf("release1 status %d: %s", code, body)
	}
	code, body = doReq("POST", "/releases", "ft", "k2", `{"package":"libz","version":"1.2.0","day":1}`)
	if code != 201 {
		t.Fatalf("release2 status %d: %s", code, body)
	}
	code, body = doReq("POST", "/advisories", "ft", "k3", `{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":95,"likelihood":300,"day":2}`)
	if code != 201 {
		t.Fatalf("advisory status %d: %s", code, body)
	}
	code, body = doReq("POST", "/deployments/d1/scans", "st", "k4", `{"day":3,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	if code != 200 {
		t.Fatalf("scan status %d: %s", code, body)
	}
	code, body = doReq("POST", "/tokens", "ot", "k5", `{"role":"feed","token":"ft-v2","day":4}`)
	if code != 200 {
		t.Fatalf("rotate status %d: %s", code, body)
	}
	code, body = doReq("POST", "/releases", "ft-v2", "k-refusal", `{"package":"libz","version":"2.0.0","day":1}`)
	if code != 409 {
		t.Fatalf("stale refusal status %d: %s", code, body)
	}
	code, planBefore := doReq("POST", "/plans", "ot", "k6", `{"day":7,"slots":1}`)
	if code != 201 {
		t.Fatalf("plan status %d: %s", code, planBefore)
	}

	// Abruptly SIGKILL the process!
	if err := proc.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	_, _ = proc.Process.Wait()
	proc = nil

	// Restart on the same DATA_DIR
	proc = startProc()

	// Verify old feed token still invalid, new feed token valid + replays refusal, plan replays identically, exposure fix_by preserved!
	code, _ = doReq("POST", "/releases", "ft", "post-old", `{"package":"libz","version":"3.0.0","day":7}`)
	if code != 401 {
		t.Fatalf("expected 401 for revoked token after SIGKILL, got %d", code)
	}
	code, body = doReq("POST", "/releases", "ft-v2", "k-refusal", `{"package":"libz","version":"2.0.0","day":1}`)
	if code != 409 || !strings.Contains(body, "stale_time") {
		t.Fatalf("expected replayed 409 stale_time after SIGKILL, got %d %s", code, body)
	}
	code, planAfter := doReq("POST", "/plans", "ot", "k6", `{"day":7,"slots":1}`)
	if code != 201 || planAfter != planBefore {
		t.Fatalf("plan replay mismatch after SIGKILL: got %d %s, want 201 %s", code, planAfter, planBefore)
	}
	code, expBody := doReq("GET", "/exposures", "ot", "", "")
	if code != 200 || !strings.Contains(expBody, `"fix_by":10`) || !strings.Contains(expBody, `"opened_day":3`) {
		t.Fatalf("exposure not preserved after SIGKILL: %d %s", code, expBody)
	}
}

func TestPlannerLargeDayNoPanic(t *testing.T) {
	env := newTestEnv(t)

	// Exact Reviewer repro from review-2-2021638.md:
	// deployment d (criticality 1, windows [0]), day = 9223372036854775807 (mod 7 == 0),
	// POST /plans must return 201 with upgrade d/a -> 2.0.0 (no panic).
	resp, b := env.req("POST", "/_test/reset", "", "", `{
		"teams": [{"team_id": "t", "token": "tt"}],
		"deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 1, "windows": [0]}],
		"feed_token": "f", "scanner_token": "s", "ops_token": "o"
	}`)
	env.mustStatus(resp, b, http.StatusNoContent)

	const boundaryDay = "9223372036854775807"
	resp, b = env.req("POST", "/releases", "f", "r1", `{"package":"a","version":"1.0.0","day":`+boundaryDay+`}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", "f", "r2", `{"package":"a","version":"2.0.0","day":`+boundaryDay+`}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d/scans", "s", "sc1", `{"day":`+boundaryDay+`,"packages":[{"package":"a","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories", "f", "adv1",
		`{"advisory_id":"A","package":"a","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":100,"likelihood":0,"day":`+boundaryDay+`}`)
	env.mustStatus(resp, b, http.StatusCreated)

	resp, b = env.req("POST", "/plans", "o", "plan-max-i64", `{"day":`+boundaryDay+`,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var pr struct {
		Plan Plan `json:"plan"`
	}
	if err := json.Unmarshal(b, &pr); err != nil {
		t.Fatalf("unmarshal plan: %v; body=%s", err, string(b))
	}
	if pr.Plan.Day.String() != boundaryDay || len(pr.Plan.Upgrades) != 1 ||
		pr.Plan.Upgrades[0].DeploymentID != "d" || pr.Plan.Upgrades[0].Package != "a" || pr.Plan.Upgrades[0].Version != "2.0.0" {
		t.Fatalf("unexpected plan at %s: %s", boundaryDay, string(b))
	}

	// Also test a valid day far beyond int64/uint64: 99999999999999999999999999999999995 (mod 7 == 0)
	beyondDay := "99999999999999999999999999999999995"
	parsedBeyond, err := ParseDayString(beyondDay)
	if err != nil || parsedBeyond.Mod7() != 0 {
		t.Fatalf("expected %s mod 7 == 0, got %v err=%v", beyondDay, parsedBeyond.Mod7(), err)
	}
	resp, b = env.req("POST", "/plans", "o", "plan-beyond-i64", `{"day":`+beyondDay+`,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"day":`+beyondDay) || !strings.Contains(string(b), `"version":"2.0.0"`) {
		t.Fatalf("unexpected plan beyond int64: %s", string(b))
	}
}
