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

func TestConcurrency50InFlight(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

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
				body := fmt.Sprintf(`{"package":"pkg-%d","version":"1.0.0","day":1}`, id)
				r, _ = http.NewRequest("POST", env.ts.URL+"/releases", strings.NewReader(body))
				r.Header.Set("Authorization", "Bearer "+env.feed)
				r.Header.Set("Idempotency-Key", fmt.Sprintf("conc-rel-%d", id))
			case 1:
				r, _ = http.NewRequest("POST", env.ts.URL+"/releases", strings.NewReader(`{"package":"libz","version":"1.0.0","day":0}`))
				r.Header.Set("Authorization", "Bearer "+env.feed)
				r.Header.Set("Idempotency-Key", "seed-r1")
			case 2:
				r, _ = http.NewRequest("GET", env.ts.URL+"/exposures", nil)
				r.Header.Set("Authorization", "Bearer "+env.ops)
			case 3:
				r, _ = http.NewRequest("GET", env.ts.URL+"/summary", nil)
				r.Header.Set("Authorization", "Bearer "+env.ops)
			case 4:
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
	code, body = doReq("POST", "/releases", "ft", "k1", `{"ecosystem":"heron","package":"libz","version":"1.0","day":1}`)
	if code != 201 {
		t.Fatalf("release1 status %d: %s", code, body)
	}
	code, body = doReq("POST", "/releases", "ft", "k2", `{"ecosystem":"heron","package":"libz","version":"2.0","day":1}`)
	if code != 201 {
		t.Fatalf("release2 status %d: %s", code, body)
	}
	code, body = doReq("POST", "/advisories", "ft", "k3", `{"advisory_id":"A1","ecosystem":"heron","package":"libz","ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":95,"likelihood":300,"day":2}`)
	if code != 201 {
		t.Fatalf("advisory status %d: %s", code, body)
	}
	code, body = doReq("POST", "/deployments/d1/scans", "st", "k4", `{"day":3,"packages":[{"ecosystem":"heron","package":"libz","version":"1.0.0"}]}`)
	if code != 200 {
		t.Fatalf("scan status %d: %s", code, body)
	}
	code, body = doReq("POST", "/yanks", "ft", "k-yank", `{"ecosystem":"heron","package":"libz","version":"2.0.0","day":4}`)
	if code != 200 {
		t.Fatalf("yank status %d: %s", code, body)
	}
	code, body = doReq("POST", "/freezes", "tt1", "k-frz", `{"deployment_id":"d1","from":10,"until":12,"day":4}`)
	if code != 201 {
		t.Fatalf("freeze status %d: %s", code, body)
	}
	code, body = doReq("POST", "/tokens", "ot", "k5", `{"role":"feed","token":"ft-v2","day":4}`)
	if code != 200 {
		t.Fatalf("rotate status %d: %s", code, body)
	}
	code, body = doReq("POST", "/releases", "ft-v2", "k-refusal", `{"package":"libz","version":"2.0.0","day":1}`)
	if code != 409 {
		t.Fatalf("stale refusal status %d: %s", code, body)
	}

	// Abruptly SIGKILL the process!
	if err := proc.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	_, _ = proc.Process.Wait()
	proc = nil

	proc = startProc()

	// Verify rotated token, refusal replay, yank (2.0 cannot be planned), and freeze all survived SIGKILL!
	code, _ = doReq("POST", "/releases", "ft", "post-old", `{"package":"libz","version":"3.0.0","day":7}`)
	if code != 401 {
		t.Fatalf("expected 401 for revoked token after SIGKILL, got %d", code)
	}
	code, body = doReq("POST", "/releases", "ft-v2", "k-refusal", `{"package":"libz","version":"2.0.0","day":1}`)
	if code != 409 || !strings.Contains(body, "stale_time") {
		t.Fatalf("expected replayed 409 stale_time after SIGKILL, got %d %s", code, body)
	}
	code, planBody := doReq("POST", "/plans", "ot", "k-plan7", `{"day":7,"slots":1}`)
	if code != 201 || !strings.Contains(planBody, `"upgrades":[]`) {
		t.Fatalf("yanked release 2.0 must not be planned after SIGKILL, got %d %s", code, planBody)
	}
	code, expBody := doReq("GET", "/exposures", "ot", "", "")
	if code != 200 || !strings.Contains(expBody, `"fix_by":10`) || !strings.Contains(expBody, `"ecosystem":"heron"`) || !strings.Contains(expBody, `"version":"1.0.0"`) {
		t.Fatalf("exposure not preserved after SIGKILL: %d %s", code, expBody)
	}
}

func TestPlannerLargeDayNoPanic(t *testing.T) {
	env := newTestEnv(t)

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
		pr.Plan.Upgrades[0].DeploymentID != "d" || pr.Plan.Upgrades[0].Ecosystem != EcoPlain ||
		pr.Plan.Upgrades[0].Package != "a" || pr.Plan.Upgrades[0].Version != "2.0.0" {
		t.Fatalf("unexpected plan at %s: %s", boundaryDay, string(b))
	}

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

func TestStage2SharedSlotSharingAndPlainAccounting(t *testing.T) {
	env := newTestEnv(t)
	body := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0]},
			{"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0]},
			{"deployment_id": "d3", "team_id": "t1", "criticality": 2, "windows": [0]},
			{"deployment_id": "d4", "team_id": "t1", "criticality": 3, "windows": [0]}
		],
		"feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", body)
	env.mustStatus(resp, b, http.StatusNoContent)

	// Releases: heron libz 1.0 and 2.0; plain libp 1.0.0 and 2.0.0
	for _, r := range []string{
		`{"ecosystem":"heron","package":"libz","version":"1.0","day":0}`,
		`{"ecosystem":"heron","package":"libz","version":"2.0","day":0}`,
		`{"ecosystem":"plain","package":"libp","version":"1.0.0","day":0}`,
		`{"ecosystem":"plain","package":"libp","version":"2.0.0","day":0}`,
	} {
		resp, b = env.req("POST", "/releases", env.feed, "r-"+r, r)
		env.mustStatus(resp, b, http.StatusCreated)
	}

	// heron libz sev 50 on d1,d2,d3 (individual weight 2*50=100, combined 300 in 1 shared slot!)
	// plain libp sev 80 on d4 (weight 3*80=240 in 1 slot)
	resp, b = env.req("POST", "/advisories", env.feed, "ah",
		`{"advisory_id":"AH","ecosystem":"heron","package":"libz","ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":50,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "ap",
		`{"advisory_id":"AP","ecosystem":"plain","package":"libp","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":80,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)

	for _, d := range []string{"d1", "d2", "d3"} {
		resp, b = env.req("POST", "/deployments/"+d+"/scans", env.scanner, "sc-"+d,
			`{"day":0,"packages":[{"ecosystem":"heron","package":"libz","version":"1.0.0"}]}`)
		env.mustStatus(resp, b, http.StatusOK)
	}
	resp, b = env.req("POST", "/deployments/d4/scans", env.scanner, "sc-d4",
		`{"day":0,"packages":[{"ecosystem":"plain","package":"libp","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// slots=1: must pick shared slot heron libz -> "2.0" across all 3 deployments (d1, d2, d3) = 3 upgrades in 1 slot!
	resp, b = env.req("POST", "/plans", env.ops, "p0", `{"day":0,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var pr struct {
		Plan Plan `json:"plan"`
	}
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 3 {
		t.Fatalf("expected 3 shared-slot upgrades in 1 slot, got %+v", pr.Plan.Upgrades)
	}
	for _, u := range pr.Plan.Upgrades {
		if u.Ecosystem != EcoHeron || u.Package != "libz" || u.Version != "2.0" {
			t.Fatalf("unexpected shared upgrade: %+v", u)
		}
	}

	// slots=2 on day 7: picks all 4 upgrades (3 heron sharing 1 slot + 1 plain taking 1 slot)!
	resp, b = env.req("POST", "/plans", env.ops, "p7", `{"day":7,"slots":2}`)
	env.mustStatus(resp, b, http.StatusCreated)
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 4 {
		t.Fatalf("expected 4 upgrades in 2 slots, got %+v", pr.Plan.Upgrades)
	}
}

func TestStage2FreezeAwarePriority(t *testing.T) {
	env := newTestEnv(t)
	body := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d_free",        "team_id": "t1", "criticality": 3, "windows": [0,1,2,3,4,5,6]},
			{"deployment_id": "d_freeze_soon", "team_id": "t1", "criticality": 3, "windows": [0,1,2,3,4,5,6]}
		],
		"feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", body)
	env.mustStatus(resp, b, http.StatusNoContent)

	resp, b = env.req("POST", "/releases", env.feed, "r1", `{"package":"libz","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", env.feed, "r2", `{"package":"libz","version":"2.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "a1",
		`{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":70,"likelihood":100,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d_free/scans", env.scanner, "s1", `{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d_freeze_soon/scans", env.scanner, "s2", `{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Freeze d_freeze_soon for [1, 14]
	resp, b = env.req("POST", "/freezes", env.ops, "frz1", `{"deployment_id":"d_freeze_soon","from":1,"until":14,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// On day 0 with slots=1, d_freeze_soon has freeze-aware delta=15 vs d_free delta=1 -> must patch d_freeze_soon first!
	resp, b = env.req("POST", "/plans", env.ops, "p0", `{"day":0,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var pr struct {
		Plan Plan `json:"plan"`
	}
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 1 || pr.Plan.Upgrades[0].DeploymentID != "d_freeze_soon" {
		t.Fatalf("expected freeze-imminent d_freeze_soon first, got %+v", pr.Plan.Upgrades)
	}
}

func TestStage2PlannerRules3And4Fallback(t *testing.T) {
	env := newTestEnv(t)
	body := `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}
		],
		"feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", body)
	env.mustStatus(resp, b, http.StatusNoContent)

	for _, r := range []string{
		`{"ecosystem":"wren","package":"p-zero","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"p-zero","version":"1.1.0","day":0}`,
		`{"ecosystem":"crane","package":"p-neg","version":"1.0","day":0}`,
		`{"ecosystem":"crane","package":"p-neg","version":"2.0","day":0}`,
	} {
		resp, b = env.req("POST", "/releases", env.feed, "r-"+r, r)
		env.mustStatus(resp, b, http.StatusCreated)
	}
	for i, a := range []string{
		`{"advisory_id":"AZ","ecosystem":"wren","package":"p-zero","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":0,"likelihood":0,"day":0}`,
		`{"advisory_id":"AN1","ecosystem":"crane","package":"p-neg","ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":10,"likelihood":0,"day":0}`,
		`{"advisory_id":"AN2","ecosystem":"crane","package":"p-neg","ranges":[{"introduced":"2.0","fixed":null}],"severity":90,"likelihood":0,"day":0}`,
	} {
		resp, b = env.req("POST", "/advisories", env.feed, fmt.Sprintf("a%d", i), a)
		env.mustStatus(resp, b, http.StatusCreated)
	}
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "sc1", `{"day":0,"packages":[
		{"ecosystem":"wren","package":"p-zero","version":"1.0.0"},
		{"ecosystem":"crane","package":"p-neg","version":"1.0"}
	]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// slots=1 -> picks p-zero (score 0) over p-neg (score < 0)
	resp, b = env.req("POST", "/plans", env.ops, "p0", `{"day":0,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var pr struct {
		Plan Plan `json:"plan"`
	}
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 1 || pr.Plan.Upgrades[0].Package != "p-zero" {
		t.Fatalf("expected p-zero before negative fallback, got %+v", pr.Plan.Upgrades)
	}

	// slots=5 on day 7 -> rule 4 requires BOTH p-zero and p-neg (2 slots used)
	resp, b = env.req("POST", "/plans", env.ops, "p7", `{"day":7,"slots":5}`)
	env.mustStatus(resp, b, http.StatusCreated)
	_ = json.Unmarshal(b, &pr)
	if len(pr.Plan.Upgrades) != 2 {
		t.Fatalf("expected rule 4 to include both p-zero and p-neg, got %+v", pr.Plan.Upgrades)
	}
}

func computeStage2StartingPlan(s *State, day Day, slots int) []Upgrade {
	if slots == 0 {
		return []Upgrade{}
	}
	dow := day.Mod7()
	type expCand struct {
		exp    *Exposure
		weight int64
	}
	var cands []expCand
	for _, exp := range s.Exposures {
		dep := s.Deployments[exp.DeploymentID]
		if dep.IsFrozenOn(day) {
			continue
		}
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
		cands = append(cands, expCand{exp: exp, weight: s.exposureWeightOnDay(exp, day)})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].weight != cands[j].weight {
			return cands[i].weight > cands[j].weight
		}
		if cands[i].exp.DeploymentID != cands[j].exp.DeploymentID {
			return cands[i].exp.DeploymentID < cands[j].exp.DeploymentID
		}
		return cands[i].exp.AdvisoryID < cands[j].exp.AdvisoryID
	})
	upgrades := []Upgrade{}
	seenDP := map[depPkgKey]bool{}
	shared := map[sharedSlotKey]bool{}
	slotsUsed := 0
	for _, c := range cands {
		exp := c.exp
		dp := depPkgKey{depID: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}
		if seenDP[dp] {
			continue
		}
		dep := s.Deployments[exp.DeploymentID]
		pk := PkgKey{Ecosystem: exp.Ecosystem, Package: exp.Package}
		curVer := dep.Packages[pk]
		adv := s.Advisories[exp.AdvisoryID]
		for _, relRec := range s.ReleaseList[pk] {
			if relRec.Yanked || relRec.Version.Compare(curVer) <= 0 || adv.Matches(relRec.Version) {
				continue
			}
			extra := 1
			sk := sharedSlotKey{eco: exp.Ecosystem, pkg: exp.Package, canon: relRec.Version.Canonical}
			if exp.Ecosystem != EcoPlain && shared[sk] {
				extra = 0
			}
			if slotsUsed+extra > slots {
				continue
			}
			seenDP[dp] = true
			if extra == 1 {
				slotsUsed++
				if exp.Ecosystem != EcoPlain {
					shared[sk] = true
				}
			}
			upgrades = append(upgrades, Upgrade{
				DeploymentID: exp.DeploymentID,
				Ecosystem:    exp.Ecosystem,
				Package:      exp.Package,
				Version:      relRec.Raw,
			})
			break
		}
	}
	return upgrades
}

func TestStage2PlannerBeatsStartingPolicyOnQuarterLoss(t *testing.T) {
	sim := func(useOptimized bool) int64 {
		st := newEmptyState()
		st.applyReset(&ResetData{
			Teams: []ResetTeam{{TeamID: "t1", Token: "tt1"}},
			Deployments: []ResetDeployment{
				{DeploymentID: "d1", TeamID: "t1", Criticality: 2, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "d2", TeamID: "t1", Criticality: 2, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "d3", TeamID: "t1", Criticality: 2, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "d_plain", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
				{DeploymentID: "d_freeze", TeamID: "t1", Criticality: 3, Windows: []int{0, 1, 2, 3, 4, 5, 6}},
			},
			FeedToken: "f", ScannerToken: "s", OpsToken: "o",
		})
		for _, p := range []ReleasePayload{
			{Ecosystem: EcoHeron, Package: "shared", Version: "1.0", Day: DayZero()},
			{Ecosystem: EcoHeron, Package: "shared", Version: "2.0", Day: DayZero()},
			{Ecosystem: EcoPlain, Package: "solo", Version: "1.0.0", Day: DayZero()},
			{Ecosystem: EcoPlain, Package: "solo", Version: "2.0.0", Day: DayZero()},
		} {
			cp := p
			_ = st.applyReleasePublished(&cp)
		}
		h1, h2 := "1.0", "2.0"
		p1, p2 := "1.0.0", "2.0.0"
		_ = st.applyAdvisoryPublished(&AdvisoryPayload{
			AdvisoryID: "AH", Ecosystem: EcoHeron, Package: "shared",
			Ranges: []Range{{Introduced: &h1, Fixed: &h2}}, Severity: 60, Likelihood: 200, Day: DayZero(),
		})
		_ = st.applyAdvisoryPublished(&AdvisoryPayload{
			AdvisoryID: "AP", Ecosystem: EcoPlain, Package: "solo",
			Ranges: []Range{{Introduced: &p1, Fixed: &p2}}, Severity: 80, Likelihood: 100, Day: DayZero(),
		})
		for _, id := range []string{"d1", "d2", "d3"} {
			_ = st.applyScanReported(&ScanPayload{DeploymentID: id, Day: DayZero(), Packages: []InstalledPackage{{Ecosystem: EcoHeron, Package: "shared", Version: "1.0"}}})
		}
		_ = st.applyScanReported(&ScanPayload{DeploymentID: "d_plain", Day: DayZero(), Packages: []InstalledPackage{{Ecosystem: EcoPlain, Package: "solo", Version: "1.0.0"}}})
		_ = st.applyScanReported(&ScanPayload{DeploymentID: "d_freeze", Day: DayZero(), Packages: []InstalledPackage{{Ecosystem: EcoPlain, Package: "solo", Version: "1.0.0"}}})
		_ = st.applyFreezeCreated(&FreezePayload{DeploymentID: "d_freeze", From: NewDay(1), Until: NewDay(14), Day: DayZero()})

		var totalLoss int64
		for d := int64(0); d < 16; d++ {
			day := NewDay(d)
			var ups []Upgrade
			if useOptimized {
				ups = st.computePlan(day, 1)
			} else {
				ups = computeStage2StartingPlan(st, day, 1)
			}
			if err := st.applyPlanCreated(&Plan{Day: day, Slots: 1, Upgrades: ups}, true); err != nil {
				t.Fatalf("plan invalid on day %d (opt=%v): %v", d, useOptimized, err)
			}
			byDep := map[string][]Upgrade{}
			for _, u := range ups {
				byDep[u.DeploymentID] = append(byDep[u.DeploymentID], u)
			}
			for depID, depUps := range byDep {
				dep := st.Deployments[depID]
				pkgs := map[PkgKey]string{}
				for k, v := range dep.Packages {
					pkgs[k] = v.Raw
				}
				for _, u := range depUps {
					pkgs[PkgKey{Ecosystem: u.Ecosystem, Package: u.Package}] = u.Version
				}
				list := make([]InstalledPackage, 0, len(pkgs))
				for k, v := range pkgs {
					list = append(list, InstalledPackage{Ecosystem: k.Ecosystem, Package: k.Package, Version: v})
				}
				_ = st.applyScanReported(&ScanPayload{DeploymentID: depID, Day: day, Packages: list})
			}
			totalLoss += st.computeSummary().Risk
		}
		return totalLoss
	}

	optLoss := sim(true)
	baseLoss := sim(false)
	t.Logf("Stage 2 quarter loss: optimized=%d, starting=%d", optLoss, baseLoss)
	if optLoss >= baseLoss {
		t.Fatalf("expected optimized loss (%d) < starting policy loss (%d)", optLoss, baseLoss)
	}
}

func TestDashboardContractAndNoExternalResources(t *testing.T) {
	env := newTestEnv(t)

	resp, b := env.req("GET", "/dashboard", "", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	ct := resp.Header.Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Fatalf("expected text/html Content-Type, got %q", ct)
	}
	html := string(b)

	// Zero external loads
	for _, forbidden := range []string{"http://", "https://", "<script src=", "<link rel=\"stylesheet\""} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("dashboard HTML must not reference external resource %q", forbidden)
		}
	}

	// Required data-testids and design.md tokens
	required := []string{
		`data-testid="dashboard-token"`,
		`data-testid="dashboard-open"`,
		`data-testid="dashboard-refresh"`,
		`data-testid="dashboard-error"`,
		`data-testid="dashboard-loading"`,
		`data-testid="dashboard-status"`,
		`data-testid="dashboard-welcome"`,
		`data-testid="summary-day"`,
		`data-testid="summary-open-exposures"`,
		`data-testid="summary-overdue"`,
		`data-testid="summary-exploited-open"`,
		`data-testid="summary-risk"`,
		`data-testid="exposures-ecosystem"`,
		`data-testid="exposures"`,
		`data-testid="exposures-empty"`,
		`<option value="">All ecosystems</option>`,
		`<option value="plain">plain</option>`,
		`<option value="wren">wren</option>`,
		`<option value="heron">heron</option>`,
		`<option value="crane">crane</option>`,
		`#1D4ED8`,
		`#F8FAFC`,
		`#0F172A`,
		`#FEF2F2`,
		`#FFFBEB`,
		`@media (max-width: 640px)`,
	}
	for _, needle := range required {
		if !strings.Contains(html, needle) {
			t.Errorf("dashboard HTML missing %q", needle)
		}
	}

	// Verify exposures-empty is AFTER </table> (sibling, not child of data-testid="exposures")
	tbodyClose := strings.Index(html, `</tbody>`)
	emptyIdx := strings.Index(html, `data-testid="exposures-empty"`)
	if tbodyClose < 0 || emptyIdx < 0 || emptyIdx < tbodyClose {
		t.Fatalf("exposures-empty must be outside [data-testid=\"exposures\"] tbody")
	}

	// Non-GET on /dashboard -> 405
	resp, b = env.req("POST", "/dashboard", "", "", "")
	env.mustErrorCode(resp, b, http.StatusMethodNotAllowed, "method_not_allowed")
}

func TestStage2NegativeSharedSlotFallbackFillsAll(t *testing.T) {
	env := newTestEnv(t)

	// Exact repro from review-4-d01f772.md:
	// 3 deployments (d1, d2, d3) running wren pkg@1.0.0 with old (sev 1) fixed at 2.0.0 and new (sev 100) introduced at 2.0.0.
	// Requesting slots=2 must account for the single shared slot (wren, pkg, 2.0.0) once and include d1, d2, AND d3
	// so Rule 4 holds (1 distinct slot used < 2 only because no further exposure-closing upgrade remains).
	body := `{
		"teams": [{"team_id": "t", "token": "tt"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t", "criticality": 1, "windows": [0]},
			{"deployment_id": "d2", "team_id": "t", "criticality": 1, "windows": [0]},
			{"deployment_id": "d3", "team_id": "t", "criticality": 1, "windows": [0]}
		],
		"feed_token": "f", "scanner_token": "s", "ops_token": "o"
	}`
	resp, b := env.req("POST", "/_test/reset", "", "", body)
	env.mustStatus(resp, b, http.StatusNoContent)

	resp, b = env.req("POST", "/releases", "f", "r1", `{"ecosystem":"wren","package":"pkg","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", "f", "r2", `{"ecosystem":"wren","package":"pkg","version":"2.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)

	for _, d := range []string{"d1", "d2", "d3"} {
		resp, b = env.req("POST", "/deployments/"+d+"/scans", "s", "sc-"+d,
			`{"day":0,"packages":[{"ecosystem":"wren","package":"pkg","version":"1.0.0"}]}`)
		env.mustStatus(resp, b, http.StatusOK)
	}
	resp, b = env.req("POST", "/advisories", "f", "a-old",
		`{"advisory_id":"old","ecosystem":"wren","package":"pkg","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":1,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", "f", "a-new",
		`{"advisory_id":"new","ecosystem":"wren","package":"pkg","ranges":[{"introduced":"2.0.0","fixed":null}],"severity":100,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)

	resp, b = env.req("POST", "/plans", "o", "plan-neg-shared", `{"day":0,"slots":2}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var pr struct {
		Plan Plan `json:"plan"`
	}
	if err := json.Unmarshal(b, &pr); err != nil {
		t.Fatalf("unmarshal plan: %v; body=%s", err, string(b))
	}
	if len(pr.Plan.Upgrades) != 3 {
		t.Fatalf("expected all 3 deployments (d1, d2, d3) upgraded on 1 shared slot, got %s", string(b))
	}
	gotDeps := map[string]bool{}
	distinctSlots := map[string]bool{}
	for _, u := range pr.Plan.Upgrades {
		if u.Ecosystem != EcoWren || u.Package != "pkg" || u.Version != "2.0.0" {
			t.Fatalf("unexpected upgrade: %+v", u)
		}
		gotDeps[u.DeploymentID] = true
		distinctSlots[u.Ecosystem+"\x00"+u.Package+"\x00"+u.Version] = true
	}
	if !gotDeps["d1"] || !gotDeps["d2"] || !gotDeps["d3"] {
		t.Fatalf("expected d1, d2, and d3 in upgrades, got %+v", pr.Plan.Upgrades)
	}
	if len(distinctSlots) != 1 {
		t.Fatalf("expected 1 distinct shared slot, got %d", len(distinctSlots))
	}

	// Verify export -> import round-trip passes strict Rule 3 & Rule 4 verification on this plan!
	resp, expRaw := env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(resp, expRaw, http.StatusOK)
	env2 := newTestEnv(t)
	resp, b = env2.req("POST", "/_test/import", "", "", string(expRaw))
	env2.mustStatus(resp, b, http.StatusNoContent)
}
