package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testEnv struct {
	t       *testing.T
	dir     string
	store   *Store
	srv     *Server
	ts      *httptest.Server
	feed    string
	scanner string
	ops     string
	t1      string
	t2      string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	srv := NewServer(store)
	ts := httptest.NewServer(srv)
	env := &testEnv{
		t:       t,
		dir:     dir,
		store:   store,
		srv:     srv,
		ts:      ts,
		feed:    "tok-feed",
		scanner: "tok-scanner",
		ops:     "tok-ops",
		t1:      "tok-t1",
		t2:      "tok-t2",
	}
	t.Cleanup(func() {
		ts.Close()
		_ = store.Close()
	})
	return env
}

func (e *testEnv) restart() {
	e.t.Helper()
	e.ts.Close()
	if err := e.store.Close(); err != nil {
		e.t.Fatalf("Close store: %v", err)
	}
	store, err := OpenStore(e.dir)
	if err != nil {
		e.t.Fatalf("reopen store: %v", err)
	}
	e.store = store
	e.srv = NewServer(store)
	e.ts = httptest.NewServer(e.srv)
}

func (e *testEnv) req(method, path, token, idemKey, body string) (*http.Response, []byte) {
	e.t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	r, err := http.NewRequest(method, e.ts.URL+path, rdr)
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if idemKey != "" {
		r.Header.Set("Idempotency-Key", idemKey)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		e.t.Fatalf("Do %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("ReadAll: %v", err)
	}
	return resp, b
}

func (e *testEnv) mustStatus(resp *http.Response, body []byte, want int) {
	e.t.Helper()
	if resp.StatusCode != want {
		e.t.Fatalf("got status %d, want %d; body=%s", resp.StatusCode, want, string(body))
	}
}

func (e *testEnv) mustErrorCode(resp *http.Response, body []byte, wantStatus int, wantCode string) {
	e.t.Helper()
	e.mustStatus(resp, body, wantStatus)
	var eb ErrorBody
	if err := json.Unmarshal(body, &eb); err != nil {
		e.t.Fatalf("unmarshal error body %q: %v", string(body), err)
	}
	if eb.Error.Code != wantCode {
		e.t.Fatalf("got error code %q, want %q; body=%s", eb.Error.Code, wantCode, string(body))
	}
	if eb.Error.Message == "" {
		e.t.Fatalf("empty error message; body=%s", string(body))
	}
}

func (e *testEnv) defaultReset() {
	e.t.Helper()
	body := `{
		"teams": [
			{"team_id": "t1", "token": "tok-t1"},
			{"team_id": "t2", "token": "tok-t2"}
		],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
			{"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1, 4]},
			{"deployment_id": "d3", "team_id": "t2", "criticality": 2, "windows": [0, 2, 5]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`
	resp, b := e.req("POST", "/_test/reset", "", "", body)
	e.mustStatus(resp, b, http.StatusNoContent)
}

func TestHealthAndPreReset(t *testing.T) {
	env := newTestEnv(t)

	resp, b := env.req("GET", "/health", "", "", "")
	env.mustStatus(resp, b, http.StatusOK)

	resp, b = env.req("GET", "/summary", "anything", "", "")
	env.mustErrorCode(resp, b, http.StatusUnauthorized, "unauthenticated")

	resp, b = env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"events":[]`) {
		t.Fatalf("expected empty events array before reset, got %s", string(b))
	}
}

func TestResetValidationLeavesStateIntact(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Publish a release so we can verify invalid reset leaves it untouched.
	resp, b := env.req("POST", "/releases", env.feed, "r1", `{"package":"libz","version":"1.0.0","day":2}`)
	env.mustStatus(resp, b, http.StatusCreated)

	badBodies := []string{
		`{}`,
		`{"teams":[],"deployments":[],"feed_token":"a","scanner_token":"a","ops_token":"c"}`,                                                                                                   // duplicate token
		`{"teams":[{"team_id":"t1","token":"t1"}],"deployments":[{"deployment_id":"d1","team_id":"t2","criticality":3,"windows":[0]}],"feed_token":"f","scanner_token":"s","ops_token":"o"}`,   // unknown team
		`{"teams":[{"team_id":"t1","token":"t1"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":6,"windows":[0]}],"feed_token":"f","scanner_token":"s","ops_token":"o"}`,   // criticality > 5
		`{"teams":[{"team_id":"t1","token":"t1"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,0]}],"feed_token":"f","scanner_token":"s","ops_token":"o"}`, // duplicate window
		`{"teams":[{"team_id":"t1","token":"t1"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[]}],"feed_token":"f","scanner_token":"s","ops_token":"o"}`,    // empty windows
		`{"teams":[{"team_id":"t1","token":"t1"}],"deployments":[],"feed_token":"f","scanner_token":"s","ops_token":"o","extra":1}`,                                                            // unknown field
		`{"Teams":[],"deployments":[],"feed_token":"f","scanner_token":"s","ops_token":"o"}`,                                                                                                   // wrong case
		`{"teams":[],"deployments":[],"feed_token":"f","scanner_token":"s","ops_token":"o"} trailing`,                                                                                          // trailing bytes
	}

	for i, bad := range badBodies {
		resp, b = env.req("POST", "/_test/reset", "", "", bad)
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
		_ = i
	}

	// Verify state unchanged: summary still works with old ops token and day=2.
	resp, b = env.req("GET", "/summary", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	var sum SummaryView
	if err := json.Unmarshal(b, &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if !sum.Day.Equal(NewDay(2)) {
		t.Fatalf("expected day 2 after failed resets, got %s", sum.Day)
	}
}

func TestRequestCheckOrderAndStrictValidation(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Advance day to 5
	resp, b := env.req("POST", "/releases", env.feed, "rel-1", `{"package":"libz","version":"1.0.0","day":5}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// 1 before 2,3,4: missing token with unknown deployment and bad body -> 401
	resp, b = env.req("POST", "/deployments/unknown/scans", "", "", `not-json`)
	env.mustErrorCode(resp, b, http.StatusUnauthorized, "unauthenticated")

	// 2 before 3,4: wrong role (team) on unknown deployment with bad body -> 403
	resp, b = env.req("POST", "/deployments/unknown/scans", env.t1, "", `not-json`)
	env.mustErrorCode(resp, b, http.StatusForbidden, "forbidden")

	// 3 before 4: right role (scanner) on unknown deployment without Idempotency-Key & bad body -> 404
	resp, b = env.req("POST", "/deployments/unknown/scans", env.scanner, "", `not-json`)
	env.mustErrorCode(resp, b, http.StatusNotFound, "not_found")

	// 4 before 5,6: missing Idempotency-Key with stale day -> 422
	resp, b = env.req("POST", "/releases", env.feed, "", `{"package":"libz","version":"1.0.1","day":1}`)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// 4: whitespace-only or >200 char Idempotency-Key -> 422
	resp, b = env.req("POST", "/releases", env.feed, "   ", `{"package":"libz","version":"1.0.1","day":5}`)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	resp, b = env.req("POST", "/releases", env.feed, strings.Repeat("x", 201), `{"package":"libz","version":"1.0.1","day":5}`)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// 4: strict JSON checks (case sensitivity, float for int, duplicate key, unknown key, version leading zero, bad pkg)
	badReleaseBodies := []string{
		`{"Package":"libz","version":"1.0.1","day":5}`,
		`{"package":"libz","version":"1.0.1","day":5.0}`,
		`{"package":"libz","version":"1.0.1","day":5,"day":5}`,
		`{"package":"libz","version":"1.0.1","day":5,"extra":true}`,
		`{"package":"libz","version":"01.0.1","day":5}`,
		`{"package":"libz","version":"1000000000.0.1","day":5}`,
		`{"package":"-libz","version":"1.0.1","day":5}`,
		`{"package":"LibZ","version":"1.0.1","day":5}`,
		`{"package":"libz","version":"1.0.1","day":-1}`,
	}
	for _, bad := range badReleaseBodies {
		resp, b = env.req("POST", "/releases", env.feed, "bad-rel", bad)
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	}

	// 5 before 6: replay of rel-1 (day=5) after day advances to 10 still replays 201!
	resp, b = env.req("POST", "/releases", env.feed, "rel-2", `{"package":"libz","version":"2.0.0","day":10}`)
	env.mustStatus(resp, b, http.StatusCreated)
	// Same semantic body, different key order + whitespace -> replay!
	resp, b = env.req("POST", "/releases", env.feed, "rel-1", `{ "day" : 5 , "version" : "1.0.0" , "package" : "libz" }`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"version":"1.0.0"`) {
		t.Fatalf("expected replayed rel-1 response, got %s", string(b))
	}

	// 5 before 6: same key with different body and stale day -> 409 idempotency_key_reuse (not stale_time)
	resp, b = env.req("POST", "/releases", env.feed, "rel-1", `{"package":"libz","version":"3.0.0","day":1}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "idempotency_key_reuse")

	// 6 before 7: new key with stale day AND already-released version -> 409 stale_time (not already_released)
	resp, b = env.req("POST", "/releases", env.feed, "stale-1", `{"package":"libz","version":"1.0.0","day":3}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "stale_time")

	// Retry stale-1 -> replays exact 409 stale_time
	resp, b = env.req("POST", "/releases", env.feed, "stale-1", `{"package":"libz","version":"1.0.0","day":3}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "stale_time")

	// 7: refusal does NOT advance highest_accepted_day!
	resp, b = env.req("POST", "/releases", env.feed, "dup-1", `{"package":"libz","version":"1.0.0","day":99}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "already_released")
	resp, b = env.req("GET", "/summary", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	var sum SummaryView
	_ = json.Unmarshal(b, &sum)
	if !sum.Day.Equal(NewDay(10)) {
		t.Fatalf("refusal should not advance day; got %s, want 10", sum.Day)
	}
}

func TestAuthAndTokenRotation(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Team accessing own deployment -> 200; other team's deployment -> 404 (not 403!)
	resp, b := env.req("GET", "/deployments/d1", env.t1, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"packages":[]`) || !strings.Contains(string(b), `"last_scan_day":null`) {
		t.Fatalf("unexpected deployment before scan: %s", string(b))
	}
	resp, b = env.req("GET", "/deployments/d3", env.t1, "", "")
	env.mustErrorCode(resp, b, http.StatusNotFound, "not_found")
	resp, b = env.req("GET", "/exposures?deployment_id=d3", env.t1, "", "")
	env.mustErrorCode(resp, b, http.StatusNotFound, "not_found")

	// Non-ops calling POST /tokens -> 403
	resp, b = env.req("POST", "/tokens", env.feed, "t-rot-0", `{"role":"feed","token":"new-f","day":1}`)
	env.mustErrorCode(resp, b, http.StatusForbidden, "forbidden")

	// Invalid /tokens bodies -> 422 (both role and team_id, neither, role=ops)
	for _, bad := range []string{
		`{"role":"feed","team_id":"t1","token":"x","day":1}`,
		`{"token":"x","day":1}`,
		`{"role":"ops","token":"x","day":1}`,
		`{"role":"team","token":"x","day":1}`,
	} {
		resp, b = env.req("POST", "/tokens", env.ops, "t-bad", bad)
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	}

	// Unknown team_id -> 404 recorded under idempotency key
	resp, b = env.req("POST", "/tokens", env.ops, "tok-unknown-team", `{"team_id":"no-such","token":"tok-fresh","day":1}`)
	env.mustErrorCode(resp, b, http.StatusNotFound, "not_found")
	// Replaying same key returns 404 again
	resp, b = env.req("POST", "/tokens", env.ops, "tok-unknown-team", `{"team_id":"no-such","token":"tok-fresh","day":1}`)
	env.mustErrorCode(resp, b, http.StatusNotFound, "not_found")
	// Note: tok-fresh was NOT consumed by the failed call!

	// Feed publishes a release with key "feed-k1"
	resp, b = env.req("POST", "/releases", env.feed, "feed-k1", `{"package":"libz","version":"1.0.0","day":2}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Rotate feed token to tok-feed-2
	resp, b = env.req("POST", "/tokens", env.ops, "rot-feed", `{"role":"feed","token":"tok-feed-2","day":3}`)
	env.mustStatus(resp, b, http.StatusOK)
	if strings.Contains(string(b), "tok-feed-2") {
		t.Fatalf("token must never be echoed in response: %s", string(b))
	}
	if !strings.Contains(string(b), `"role":"feed"`) || !strings.Contains(string(b), `"day":3`) {
		t.Fatalf("unexpected token response: %s", string(b))
	}

	// Old feed token is now 401
	resp, b = env.req("POST", "/releases", env.feed, "feed-k2", `{"package":"libz","version":"1.1.0","day":3}`)
	env.mustErrorCode(resp, b, http.StatusUnauthorized, "unauthenticated")

	// New feed token keeps feed's idempotency keys ("feed-k1" replays 201 even though day is now 3!)
	resp, b = env.req("POST", "/releases", "tok-feed-2", "feed-k1", `{"package":"libz","version":"1.0.0","day":2}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Old feed token cannot be reused by any caller -> 409 token_taken
	resp, b = env.req("POST", "/tokens", env.ops, "reuse-old-tok", `{"team_id":"t1","token":"tok-feed","day":4}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "token_taken")

	// Rotate team t1 token using tok-fresh (which was not consumed by failed unknown team call)
	resp, b = env.req("POST", "/tokens", env.ops, "rot-t1", `{"team_id":"t1","token":"tok-fresh","day":4}`)
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"team_id":"t1"`) || strings.Contains(string(b), "tok-fresh") {
		t.Fatalf("unexpected team token response: %s", string(b))
	}
	resp, b = env.req("GET", "/deployments/d1", "tok-fresh", "", "")
	env.mustStatus(resp, b, http.StatusOK)
}

func TestExposuresLifecycleSummaryAndPagination(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Release libz 1.0.0, 1.1.0, 1.2.0, 1.10.0, and app 0.1.0
	for i, rv := range [][2]string{
		{"libz", "1.0.0"},
		{"libz", "1.1.0"},
		{"libz", "1.2.0"},
		{"libz", "1.10.0"},
		{"app", "0.1.0"},
	} {
		resp, b := env.req("POST", "/releases", env.feed, "r-"+rv[0]+"-"+rv[1],
			`{"package":"`+rv[0]+`","version":"`+rv[1]+`","day":0}`)
		env.mustStatus(resp, b, http.StatusCreated)
		_ = i
	}

	// Scan d1 (crit 3, t1) with libz 1.0.0 and app 0.1.0 on day 2
	resp, b := env.req("POST", "/deployments/d1/scans", env.scanner, "s1",
		`{"day":2,"packages":[{"package":"libz","version":"1.0.0"},{"package":"app","version":"0.1.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	// Packages must be sorted alphabetically: app before libz
	if strings.Index(string(b), `"app"`) > strings.Index(string(b), `"libz"`) {
		t.Fatalf("expected packages sorted by name, got %s", string(b))
	}

	// Publish A1 on libz [1.0.0, 1.10.0) severity 95 (SLA +7), day 3 -> opens exposure on d1 (opened=3, fix_by=10)
	resp, b = env.req("POST", "/advisories", env.feed, "adv1",
		`{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.10.0"}],"severity":95,"likelihood":200,"day":3}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Publish A2 on libz [null, 1.2.0) severity 75 (SLA +30), day 3 -> opens exposure on d1 (opened=3, fix_by=33)
	resp, b = env.req("POST", "/advisories", env.feed, "adv2",
		`{"advisory_id":"A2","package":"libz","ranges":[{"introduced":null,"fixed":"1.2.0"}],"severity":75,"likelihood":100,"day":3}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Publish A3 on app [null, null] severity 50 (SLA +90), day 3 -> opens exposure on d1 (opened=3, fix_by=93)
	resp, b = env.req("POST", "/advisories", env.feed, "adv3",
		`{"advisory_id":"A3","package":"app","ranges":[{"introduced":null,"fixed":null}],"severity":50,"likelihood":50,"day":3}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Publish A4 on unreleased package futurepkg severity 20 (SLA +180), day 3 -> allowed!
	resp, b = env.req("POST", "/advisories", env.feed, "adv4",
		`{"advisory_id":"A4","package":"futurepkg","ranges":[{"introduced":"1.0.0","fixed":null}],"severity":20,"likelihood":0,"day":3}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Scan d1 with libz 1.1.0 on day 6 -> A1 and A2 BOTH remain open with original opened_day=3, fix_by=10/33, updated version=1.1.0; A3 closes (app removed)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s2",
		`{"day":6,"packages":[{"package":"libz","version":"1.1.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Scan d3 (crit 2, t2) with libz 1.0.0 on day 6 -> opens A1 (fix_by=13) and A2 (fix_by=36) on d3
	resp, b = env.req("POST", "/deployments/d3/scans", env.scanner, "s3",
		`{"day":6,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Change d1 criticality to 4 on day 10 -> does NOT change fix_by of A1 (10) or A2 (33)
	resp, b = env.req("POST", "/deployments/d1/changes", env.ops, "ch1", `{"day":10,"criticality":4}`)
	env.mustStatus(resp, b, http.StatusOK)

	// On day 10: A1 on d1 has fix_by=10 -> NOT overdue yet (10 > 10 is false)!
	resp, b = env.req("GET", "/exposures?deployment_id=d1", env.t1, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	var expResp struct {
		Exposures []ExposureView `json:"exposures"`
		HasMore   bool           `json:"has_more"`
	}
	if err := json.Unmarshal(b, &expResp); err != nil {
		t.Fatalf("unmarshal exposures: %v", err)
	}
	if len(expResp.Exposures) != 2 || expResp.HasMore {
		t.Fatalf("expected 2 exposures for d1, got %+v", expResp)
	}
	if expResp.Exposures[0].AdvisoryID != "A1" || expResp.Exposures[0].Version != "1.1.0" ||
		!expResp.Exposures[0].OpenedDay.Equal(NewDay(3)) || !expResp.Exposures[0].FixBy.Equal(NewDay(10)) || expResp.Exposures[0].Overdue {
		t.Fatalf("unexpected d1/A1 exposure: %+v", expResp.Exposures[0])
	}

	// Flag A1 exploited on day 11 -> now d=11 > fix_by(10) so d1/A1 is BOTH exploited (10x) AND overdue (5x)!
	resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, "exp1", `{"day":11}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Check GET /summary on day 11:
	// d1 (crit 4): A1 (sev 95, exploited 10x, overdue 5x) = 4*95*50 = 19000; A2 (sev 75, 1x, 1x) = 300
	// d3 (crit 2): A1 (sev 95, exploited 10x, not overdue since fix_by=13) = 2*95*10 = 1900; A2 (sev 75, 1x, 1x) = 150
	// Total: open=4, overdue=1, exploited_open=2, risk=21350
	resp, b = env.req("GET", "/summary", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	var sum SummaryView
	if err := json.Unmarshal(b, &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if !sum.Day.Equal(NewDay(11)) || sum.OpenExposures != 4 || sum.Overdue != 1 || sum.ExploitedOpen != 2 || sum.Risk != 21350 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// Pagination across all 4 exposures as ops with limit=2
	resp, b = env.req("GET", "/exposures?limit=2", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	_ = json.Unmarshal(b, &expResp)
	if len(expResp.Exposures) != 2 || !expResp.HasMore {
		t.Fatalf("page 1 expected 2 + has_more=true, got %+v", expResp)
	}
	if expResp.Exposures[0].DeploymentID != "d1" || expResp.Exposures[0].AdvisoryID != "A1" ||
		expResp.Exposures[1].DeploymentID != "d1" || expResp.Exposures[1].AdvisoryID != "A2" {
		t.Fatalf("page 1 wrong order: %+v", expResp.Exposures)
	}

	resp, b = env.req("GET", "/exposures?limit=2&after=d1/A2", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	_ = json.Unmarshal(b, &expResp)
	if len(expResp.Exposures) != 2 || expResp.HasMore {
		t.Fatalf("page 2 expected 2 + has_more=false, got %+v", expResp)
	}
	if expResp.Exposures[0].DeploymentID != "d3" || expResp.Exposures[0].AdvisoryID != "A1" {
		t.Fatalf("page 2 wrong items: %+v", expResp.Exposures)
	}

	// Invalid limit and after -> 422
	for _, q := range []string{"limit=0", "limit=501", "limit=abc", "after=d1", "after=d1/A1/x", "after=/A1"} {
		resp, b = env.req("GET", "/exposures?"+q, env.ops, "", "")
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	}

	// Re-open test: scan d1 with libz 1.10.0 on day 12 (closes A1 and A2), then rollback to 1.0.0 on day 15 (opens new with opened_day=15)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s4",
		`{"day":12,"packages":[{"package":"libz","version":"1.10.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("GET", "/exposures?deployment_id=d1", env.t1, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"exposures":[]`) {
		t.Fatalf("expected d1 exposures closed, got %s", string(b))
	}

	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s5",
		`{"day":15,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("GET", "/exposures?deployment_id=d1", env.t1, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	_ = json.Unmarshal(b, &expResp)
	if len(expResp.Exposures) != 2 || !expResp.Exposures[0].OpenedDay.Equal(NewDay(15)) || !expResp.Exposures[0].FixBy.Equal(NewDay(22)) {
		t.Fatalf("expected reopened exposure with opened_day=15, fix_by=22, got %+v", expResp.Exposures)
	}
}

func TestPersistenceCrashRecoveryAndExportImport(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Build non-trivial state including token rotation, refusals, scans, changes, plan.
	resp, b := env.req("POST", "/releases", env.feed, "k-r1", `{"package":"libz","version":"1.0.0","day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", env.feed, "k-r2", `{"package":"libz","version":"1.2.0","day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "k-a1",
		`{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":80,"likelihood":300,"day":2}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "k-s1",
		`{"day":3,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, "k-e1", `{"day":4}`)
	env.mustStatus(resp, b, http.StatusOK)
	// Stale refusal recorded under idempotency key
	resp, b = env.req("POST", "/releases", env.feed, "k-stale", `{"package":"libz","version":"1.3.0","day":2}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "stale_time")
	// Rotate scanner token
	resp, b = env.req("POST", "/tokens", env.ops, "k-rot", `{"role":"scanner","token":"tok-scanner-v2","day":7}`)
	env.mustStatus(resp, b, http.StatusOK)
	// Create plan on day 7 (7 % 7 == 0, which is in d1.windows [0, 3])
	resp, b = env.req("POST", "/plans", env.ops, "k-plan7", `{"day":7,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	planRespOrig := append([]byte(nil), b...)

	// Append a simulated torn write without trailing '\n' directly to events.jsonl, then restart!
	logPath := filepath.Join(env.dir, "events.jsonl")
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open log for torn write: %v", err)
	}
	if _, err := f.WriteString(`{"type":"release_published","release_pub`); err != nil {
		t.Fatalf("write torn tail: %v", err)
	}
	_ = f.Close()

	env.restart()

	// Verify state survived restart + torn tail recovery:
	// 1. Old scanner token still rejected, new scanner token works
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "post-crash-old", `{"day":7,"packages":[]}`)
	env.mustErrorCode(resp, b, http.StatusUnauthorized, "unauthenticated")
	// 2. Plan idempotency replay works across restart
	resp, b = env.req("POST", "/plans", env.ops, "k-plan7", `{"day":7,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !bytes.Equal(b, planRespOrig) {
		t.Fatalf("plan replay mismatch after restart:\ngot:  %s\nwant: %s", string(b), string(planRespOrig))
	}
	// 3. Stale refusal replay works across restart
	resp, b = env.req("POST", "/releases", env.feed, "k-stale", `{"package":"libz","version":"1.3.0","day":2}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "stale_time")
	// 4. Already planned 409 works
	resp, b = env.req("POST", "/plans", env.ops, "k-plan7-new", `{"day":7,"slots":1}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "already_planned")

	// Export state
	resp, exportBytes := env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(resp, exportBytes, http.StatusOK)

	// Import into a brand-new server instance
	env2 := newTestEnv(t)
	env2.defaultReset() // put some different state first

	// Foreign / malformed imports must fail 422 and NOT disturb env2
	for _, bad := range []string{
		`{}`,
		`{"schema":"wrong","events":[]}`,
		`{"schema":"exposure-stage-1-v1","events":[{"type":"unknown"}]}`,
		`{"schema":"exposure-stage-1-v1","events":[{"type":"release_published","release_published":{"package":"libz","version":"1.0.0","day":0},"idempotency":{"caller_id":"feed","key":"k","path":"/releases","canonical_body":"{}","status":201,"response_json":{}}}]}`,
		`not json`,
	} {
		resp, b = env2.req("POST", "/_test/import", "", "", bad)
		env2.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	}
	// env2 still has its pre-import state intact
	resp, b = env2.req("GET", "/summary", env2.ops, "", "")
	env2.mustStatus(resp, b, http.StatusOK)

	// Now import valid exportBytes into env2
	resp, b = env2.req("POST", "/_test/import", "", "", string(exportBytes))
	env2.mustStatus(resp, b, http.StatusNoContent)

	// Verify env2 behaves identically to env:
	resp1, sum1 := env.req("GET", "/summary", env.ops, "", "")
	env.mustStatus(resp1, sum1, http.StatusOK)
	resp2, sum2 := env2.req("GET", "/summary", env2.ops, "", "")
	env2.mustStatus(resp2, sum2, http.StatusOK)
	if !bytes.Equal(sum1, sum2) {
		t.Fatalf("summary mismatch after import: got %s, want %s", string(sum2), string(sum1))
	}

	// Idempotency replay & rotated tokens survive import AND subsequent restart of env2!
	env2.restart()
	resp, b = env2.req("POST", "/plans", env2.ops, "k-plan7", `{"day":7,"slots":1}`)
	env2.mustStatus(resp, b, http.StatusCreated)
	resp, b = env2.req("POST", "/releases", env2.feed, "k-stale", `{"package":"libz","version":"1.3.0","day":2}`)
	env2.mustErrorCode(resp, b, http.StatusConflict, "stale_time")
	resp, b = env2.req("POST", "/tokens", env2.ops, "k-tok-reuse", `{"team_id":"t1","token":"tok-scanner","day":8}`)
	env2.mustErrorCode(resp, b, http.StatusConflict, "token_taken")
	// Scanner v2 token works after import + restart
	resp, b = env2.req("POST", "/deployments/d1/scans", "tok-scanner-v2", "k-s-after-imp", `{"day":8,"packages":[{"package":"libz","version":"1.2.0"}]}`)
	env2.mustStatus(resp, b, http.StatusOK)
}

func TestAdditionalEndpointEdgeCases(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Multiple Idempotency-Key headers -> 422
	r, _ := http.NewRequest("POST", env.ts.URL+"/releases", strings.NewReader(`{"package":"libz","version":"1.0.0","day":0}`))
	r.Header.Set("Authorization", "Bearer "+env.feed)
	r.Header.Add("Idempotency-Key", "k1")
	r.Header.Add("Idempotency-Key", "k2")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// Advisory range edge cases -> 422
	badAdvisories := []string{
		`{"advisory_id":"B1","package":"libz","ranges":[],"severity":50,"likelihood":50,"day":0}`,
		`{"advisory_id":"B1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.0.0"}],"severity":50,"likelihood":50,"day":0}`,
		`{"advisory_id":"B1","package":"libz","ranges":[{"introduced":"1.2.0","fixed":"1.1.0"}],"severity":50,"likelihood":50,"day":0}`,
		`{"advisory_id":"B1","package":"libz","ranges":[{"introduced":"1.0.0"}],"severity":50,"likelihood":50,"day":0}`,
		`{"advisory_id":"B1","package":"libz","ranges":[` + strings.Repeat(`{"introduced":null,"fixed":null},`, 10) + `{"introduced":null,"fixed":null}],"severity":50,"likelihood":50,"day":0}`,
	}
	for _, bad := range badAdvisories {
		resp, b = env.req("POST", "/advisories", env.feed, "bad-adv", bad)
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	}

	// Setup valid release & advisory
	resp, b = env.req("POST", "/releases", env.feed, "rel-z1", `{"package":"libz","version":"1.0.0","day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "adv-z1",
		`{"advisory_id":"Z1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":null}],"severity":60,"likelihood":10,"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Reusing feed's "rel-z1" key on POST /advisories -> 409 idempotency_key_reuse, original key preserved
	resp, b = env.req("POST", "/advisories", env.feed, "rel-z1",
		`{"advisory_id":"Z2","package":"libz","ranges":[{"introduced":"1.0.0","fixed":null}],"severity":60,"likelihood":10,"day":1}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "idempotency_key_reuse")
	resp, b = env.req("POST", "/releases", env.feed, "rel-z1", `{"package":"libz","version":"1.0.0","day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// GET /advisories/{id} permissions
	resp, b = env.req("GET", "/advisories/Z1", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("GET", "/advisories/Z1", env.feed, "", "")
	env.mustErrorCode(resp, b, http.StatusForbidden, "forbidden")
	resp, b = env.req("GET", "/advisories/NOPE", env.ops, "", "")
	env.mustErrorCode(resp, b, http.StatusNotFound, "not_found")

	// Exploited 409 already_exploited + replay
	resp, b = env.req("POST", "/advisories/Z1/exploited", env.feed, "ex1", `{"day":2}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories/Z1/exploited", env.feed, "ex2", `{"day":3}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "already_exploited")
	resp, b = env.req("POST", "/advisories/Z1/exploited", env.feed, "ex2", `{"day":3}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "already_exploited")

	// Scan duplicate package -> 422; unreleased package -> 409 unknown_release
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "sc-dup",
		`{"day":2,"packages":[{"package":"libz","version":"1.0.0"},{"package":"libz","version":"1.0.0"}]}`)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "sc-unrel",
		`{"day":2,"packages":[{"package":"libz","version":"9.9.9"}]}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "unknown_release")

	// Scan d1 and d3 with libz 1.0.0, verify team t1 sees only d1 in GET /exposures
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "sc-d1",
		`{"day":2,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d3/scans", env.scanner, "sc-d3",
		`{"day":2,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Reusing scanner key "sc-d1" on /deployments/d2/scans -> 409 idempotency_key_reuse
	resp, b = env.req("POST", "/deployments/d2/scans", env.scanner, "sc-d1",
		`{"day":2,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "idempotency_key_reuse")

	resp, b = env.req("GET", "/exposures", env.t1, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"deployment_id":"d1"`) || strings.Contains(string(b), `"deployment_id":"d3"`) {
		t.Fatalf("team t1 should see only d1 exposures, got %s", string(b))
	}

	// Empty packages scan closes all exposures on d1
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "sc-empty", `{"day":3,"packages":[]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("GET", "/exposures", env.t1, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"exposures":[]`) {
		t.Fatalf("expected empty exposures for t1 after empty scan, got %s", string(b))
	}

	// Changes validation: neither field or null -> 422; windows-only -> 200 preserving order
	for _, bad := range []string{
		`{"day":4}`,
		`{"day":4,"criticality":null}`,
		`{"day":4,"windows":null}`,
	} {
		resp, b = env.req("POST", "/deployments/d1/changes", env.ops, "ch-bad", bad)
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	}
	resp, b = env.req("POST", "/deployments/d1/changes", env.ops, "ch-win", `{"day":4,"windows":[5,2]}`)
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"windows":[5,2]`) {
		t.Fatalf("expected windows [5,2], got %s", string(b))
	}
}

func TestCorruptedImportIdempotencyRejected(t *testing.T) {
	env := newTestEnv(t)

	// Exact repro from review #1: empty teams/deployments, tokens f/s/o, publish release with key k, export.
	resp, b := env.req("POST", "/_test/reset", "", "", `{"teams":[],"deployments":[],"feed_token":"f","scanner_token":"s","ops_token":"o"}`)
	env.mustStatus(resp, b, http.StatusNoContent)

	resp, relOrig := env.req("POST", "/releases", "f", "k", `{"package":"a","version":"1.0.0","day":1}`)
	env.mustStatus(resp, relOrig, http.StatusCreated)

	// Also add a genuine stale_time refusal so we can test refusal tampering too.
	resp, staleOrig := env.req("POST", "/releases", "f", "k-stale", `{"package":"a","version":"2.0.0","day":0}`)
	env.mustErrorCode(resp, staleOrig, http.StatusConflict, "stale_time")

	resp, expRaw := env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(resp, expRaw, http.StatusOK)

	mutateAndExpect422 := func(name string, mutate func(doc *ExportDocument)) {
		t.Helper()
		var doc ExportDocument
		if err := json.Unmarshal(expRaw, &doc); err != nil {
			t.Fatalf("%s: unmarshal export: %v", name, err)
		}
		mutate(&doc)
		tampered, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("%s: marshal tampered: %v", name, err)
		}
		r, body := env.req("POST", "/_test/import", "", "", string(tampered))
		env.mustErrorCode(r, body, http.StatusUnprocessableEntity, "validation_failed")
	}

	// 1. Exact Reviewer repro: status=599 and response_json={"corrupted":true}
	mutateAndExpect422("corrupted status and response", func(doc *ExportDocument) {
		doc.Events[1].Idempotency.Status = 599
		doc.Events[1].Idempotency.ResponseJSON = json.RawMessage(`{"corrupted":true}`)
	})

	// 2. Modified response_json value only
	mutateAndExpect422("corrupted response payload", func(doc *ExportDocument) {
		doc.Events[1].Idempotency.ResponseJSON = json.RawMessage(`{"release":{"package":"a","version":"9.9.9","day":1}}`)
	})

	// 3. Modified caller_id
	mutateAndExpect422("corrupted caller_id", func(doc *ExportDocument) {
		doc.Events[1].Idempotency.CallerID = "ops"
	})

	// 4. Modified path
	mutateAndExpect422("corrupted path", func(doc *ExportDocument) {
		doc.Events[1].Idempotency.Path = "/plans"
	})

	// 5. Modified canonical_body
	mutateAndExpect422("corrupted canonical_body", func(doc *ExportDocument) {
		doc.Events[1].Idempotency.CanonicalBody = `{"day":2,"package":"a","version":"1.0.0"}`
	})

	// 6. Tampered refusal status, code, and message (exact repro from review-1-d1d75a7.md)
	mutateAndExpect422("corrupted refusal status", func(doc *ExportDocument) {
		doc.Events[2].Idempotency.Status = 599
		doc.Events[2].Idempotency.ResponseJSON = json.RawMessage(`{"corrupted":true}`)
	})
	mutateAndExpect422("corrupted refusal code", func(doc *ExportDocument) {
		doc.Events[2].Idempotency.ResponseJSON = json.RawMessage(`{"error":{"code":"already_released","message":"package version already released"}}`)
	})
	mutateAndExpect422("corrupted refusal message", func(doc *ExportDocument) {
		doc.Events[2].Idempotency.ResponseJSON = json.RawMessage(`{"error":{"code":"stale_time","message":"changed by corruption"}}`)
	})

	// 7. Forged refusal for a request that would NOT have been refused
	mutateAndExpect422("forged refusal", func(doc *ExportDocument) {
		doc.Events = append(doc.Events, Event{
			Type: "idempotency_recorded",
			Idempotency: &IdempotencyRecord{
				CallerID:      "feed",
				Key:           "k-forged",
				Path:          "/releases",
				CanonicalBody: `{"day":5,"package":"b","version":"1.0.0"}`,
				Status:        409,
				ResponseJSON:  json.RawMessage(`{"error":{"code":"stale_time","message":"day is older than highest accepted day"}}`),
			},
		})
	})

	// Verify state was NOT changed by any rejected import: original retries still return exact original bodies!
	resp, retryBody := env.req("POST", "/releases", "f", "k", `{"package":"a","version":"1.0.0","day":1}`)
	env.mustStatus(resp, retryBody, http.StatusCreated)
	if !bytes.Equal(retryBody, relOrig) {
		t.Fatalf("original retry changed after rejected imports:\ngot:  %s\nwant: %s", string(retryBody), string(relOrig))
	}
	resp, staleRetry := env.req("POST", "/releases", "f", "k-stale", `{"package":"a","version":"2.0.0","day":0}`)
	env.mustErrorCode(resp, staleRetry, http.StatusConflict, "stale_time")
	if !bytes.Equal(staleRetry, staleOrig) {
		t.Fatalf("original refusal changed after rejected imports:\ngot:  %s\nwant: %s", string(staleRetry), string(staleOrig))
	}

	// Verify unmodified export imports cleanly with 204 AND preserves exact response bytes (including field order) across import + restart!
	resp, b = env.req("POST", "/_test/import", "", "", string(expRaw))
	env.mustStatus(resp, b, http.StatusNoContent)
	resp, retryBody = env.req("POST", "/releases", "f", "k", `{"package":"a","version":"1.0.0","day":1}`)
	env.mustStatus(resp, retryBody, http.StatusCreated)
	if !bytes.Equal(retryBody, relOrig) {
		t.Fatalf("response bytes changed after valid import:\ngot:  %s\nwant: %s", string(retryBody), string(relOrig))
	}
	resp, staleRetry = env.req("POST", "/releases", "f", "k-stale", `{"package":"a","version":"2.0.0","day":0}`)
	env.mustErrorCode(resp, staleRetry, http.StatusConflict, "stale_time")
	if !bytes.Equal(staleRetry, staleOrig) {
		t.Fatalf("refusal response bytes changed after valid import:\ngot:  %s\nwant: %s", string(staleRetry), string(staleOrig))
	}

	env.restart()
	resp, retryBody = env.req("POST", "/releases", "f", "k", `{"package":"a","version":"1.0.0","day":1}`)
	env.mustStatus(resp, retryBody, http.StatusCreated)
	if !bytes.Equal(retryBody, relOrig) {
		t.Fatalf("response bytes changed after import+restart:\ngot:  %s\nwant: %s", string(retryBody), string(relOrig))
	}
	resp, staleRetry = env.req("POST", "/releases", "f", "k-stale", `{"package":"a","version":"2.0.0","day":0}`)
	env.mustErrorCode(resp, staleRetry, http.StatusConflict, "stale_time")
	if !bytes.Equal(staleRetry, staleOrig) {
		t.Fatalf("refusal response bytes changed after import+restart:\ngot:  %s\nwant: %s", string(staleRetry), string(staleOrig))
	}
}

func TestArbitraryPrecisionDayAndFixByNoOverflow(t *testing.T) {
	env := newTestEnv(t)

	// 1. Exact Reviewer repro at int64 max boundary: 9223372036854775807 (mod 7 == 0)
	// Note: 9223372036854775807 % 7 == 0; 9223372036854775814 % 7 == 0; 9223372036854775815 % 7 == 1
	resp, b := env.req("POST", "/_test/reset", "", "", `{
		"teams": [{"team_id": "t1", "token": "tt1"}],
		"deployments": [{"deployment_id": "d", "team_id": "t1", "criticality": 3, "windows": [0, 1]}],
		"feed_token": "f", "scanner_token": "s", "ops_token": "o"
	}`)
	env.mustStatus(resp, b, http.StatusNoContent)

	const maxI64 = "9223372036854775807"
	const fixByExact = "9223372036854775814"
	const overdueDay = "9223372036854775815"

	resp, b = env.req("POST", "/releases", "f", "r1", `{"package":"a","version":"1.0.0","day":`+maxI64+`}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", "f", "r2", `{"package":"a","version":"2.0.0","day":`+maxI64+`}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d/scans", "s", "s1", `{"day":`+maxI64+`,"packages":[{"package":"a","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories", "f", "a1", `{"advisory_id":"A","package":"a","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":100,"likelihood":0,"day":`+maxI64+`}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// GET /exposures on opening day maxI64: fix_by must be 9223372036854775814 and overdue=false!
	resp, b = env.req("GET", "/exposures", "o", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	wantSub1 := `"opened_day":` + maxI64 + `,"fix_by":` + fixByExact + `,"exploited":false,"overdue":false`
	if !strings.Contains(string(b), wantSub1) {
		t.Fatalf("unexpected exposures at MaxInt64:\ngot:  %s\nwant substring: %s", string(b), wantSub1)
	}

	// Advance day to exact fix_by (9223372036854775814): still NOT overdue (d > fix_by is false)!
	resp, b = env.req("POST", "/releases", "f", "r3", `{"package":"b","version":"1.0.0","day":`+fixByExact+`}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("GET", "/exposures", "o", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"overdue":false`) {
		t.Fatalf("expected overdue=false on exact fix_by day, got %s", string(b))
	}

	// Advance day to fix_by + 1 (9223372036854775815): now overdue=true, summary risk = 3*100*5 = 1500!
	resp, b = env.req("POST", "/plans", "o", "p-over", `{"day":`+overdueDay+`,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"day":`+overdueDay) || !strings.Contains(string(b), `"version":"2.0.0"`) {
		t.Fatalf("unexpected plan at >MaxInt64 day: %s", string(b))
	}
	resp, b = env.req("GET", "/summary", "o", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"day":`+overdueDay) || !strings.Contains(string(b), `"overdue":1`) || !strings.Contains(string(b), `"risk":1500`) {
		t.Fatalf("unexpected summary at >MaxInt64 day: %s", string(b))
	}

	// 2. Values far above int64 AND uint64 (35-digit day) + restart + export/import round-trip!
	const hugeDay = "99999999999999999999999999999999999"
	const hugeFixBy = "100000000000000000000000000000000029" // +30 for severity 75
	resp, b = env.req("POST", "/advisories", "f", "a-huge",
		`{"advisory_id":"HUGE","package":"a","ranges":[{"introduced":null,"fixed":null}],"severity":75,"likelihood":50,"day":`+hugeDay+`}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Export, restart, and import into a second server
	resp, expBytes := env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(resp, expBytes, http.StatusOK)

	env.restart()
	resp, b = env.req("GET", "/exposures", "o", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"opened_day":`+hugeDay+`,"fix_by":`+hugeFixBy+`,"exploited":false,"overdue":false`) {
		t.Fatalf("huge day exposure mismatch after restart: %s", string(b))
	}

	env2 := newTestEnv(t)
	resp, b = env2.req("POST", "/_test/import", "", "", string(expBytes))
	env2.mustStatus(resp, b, http.StatusNoContent)
	resp, b = env2.req("GET", "/exposures", "o", "", "")
	env2.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"opened_day":`+hugeDay+`,"fix_by":`+hugeFixBy+`,"exploited":false,"overdue":false`) {
		t.Fatalf("huge day exposure mismatch after import: %s", string(b))
	}
	// Stale day check works accurately on arbitrary-precision days too (maxI64 < hugeDay -> 409 stale_time)
	resp, b = env2.req("POST", "/releases", "f", "r-stale-huge", `{"package":"c","version":"1.0.0","day":`+maxI64+`}`)
	env2.mustErrorCode(resp, b, http.StatusConflict, "stale_time")
}
