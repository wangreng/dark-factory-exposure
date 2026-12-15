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
