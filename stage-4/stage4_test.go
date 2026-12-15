package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

func TestStage4AmendmentsWithdrawalsAndDynamicFixBy(t *testing.T) {
	env := newTestEnv(t)
	resp, b := env.req("POST", "/_test/reset", "", "", `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [1]},
			{"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [1]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`)
	env.mustStatus(resp, b, http.StatusNoContent)

	for i, v := range []string{"1.0.0", "1.1.0", "1.2.0", "2.0.0"} {
		resp, b = env.req("POST", "/releases", env.feed, fmt.Sprintf("r-%d", i),
			fmt.Sprintf(`{"ecosystem":"wren","package":"libz","version":"%s","day":0}`, v))
		env.mustStatus(resp, b, http.StatusCreated)
	}
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s1",
		`{"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d2/scans", env.scanner, "s2",
		`{"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.1.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Publish advisory covering < 1.1.0 (only d1 exposed), severity 50 (SLA 90 days -> fix_by 92).
	resp, b = env.req("POST", "/advisories", env.feed, "a1",
		`{"advisory_id":"A1","ecosystem":"wren","package":"libz","ranges":[{"introduced":null,"fixed":"1.1.0"}],"severity":50,"likelihood":100,"day":2}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var advResp struct {
		Advisory AdvisoryView `json:"advisory"`
	}
	if err := json.Unmarshal(b, &advResp); err != nil {
		t.Fatalf("unmarshal adv: %v", err)
	}
	if advResp.Advisory.AmendedDay != nil || advResp.Advisory.WithdrawnDay != nil {
		t.Fatalf("expected null amended_day and withdrawn_day, got %+v", advResp.Advisory)
	}

	// Auth & validation checks on amendments and withdrawal.
	resp, b = env.req("POST", "/advisories/A1/amendments", "", "k1", `{"day":5,"severity":90}`)
	env.mustStatus(resp, b, http.StatusUnauthorized)
	resp, b = env.req("POST", "/advisories/A1/amendments", env.ops, "k1", `{"day":5,"severity":90}`)
	env.mustStatus(resp, b, http.StatusForbidden)
	resp, b = env.req("POST", "/advisories/NOPE/amendments", env.feed, "k1", `{"day":5,"severity":90}`)
	env.mustStatus(resp, b, http.StatusNotFound)
	for i, bad := range []string{
		`{"day":5}`,
		`{"day":5,"ranges":[]}`,
		`{"day":5,"ranges":null}`,
		`{"day":5,"severity":101}`,
		`{"day":5,"severity":50,"extra":1}`,
	} {
		resp, b = env.req("POST", "/advisories/A1/amendments", env.feed, fmt.Sprintf("bad-%d", i), bad)
		env.mustStatus(resp, b, http.StatusUnprocessableEntity)
	}
	resp, b = env.req("POST", "/advisories/A1/withdrawal", env.feed, "bad-w", `{"day":5,"extra":1}`)
	env.mustStatus(resp, b, http.StatusUnprocessableEntity)

	// Stale amendment recorded for idempotency.
	resp, b = env.req("POST", "/advisories/A1/amendments", env.feed, "stale-am", `{"day":1,"severity":90}`)
	env.mustStatus(resp, b, http.StatusConflict)
	resp, b = env.req("POST", "/advisories/A1/amendments", env.feed, "stale-am", `{"day":1,"severity":90}`)
	env.mustStatus(resp, b, http.StatusConflict)

	// Day 10: widen ranges to < 1.2.0 and raise severity to 90 (SLA 7 days!).
	// d1 stays open with opened_day=2, fix_by becomes 2+7=9 (now OVERDUE on day 10!).
	// d2 opens with opened_day=10, fix_by=10+7=17 (NOT overdue on day 10).
	resp, b = env.req("POST", "/advisories/A1/amendments", env.feed, "am-10",
		`{"day":10,"ranges":[{"introduced":null,"fixed":"1.2.0"}],"severity":90}`)
	env.mustStatus(resp, b, http.StatusOK)
	if err := json.Unmarshal(b, &advResp); err != nil {
		t.Fatalf("unmarshal amend: %v", err)
	}
	if advResp.Advisory.Severity != 90 || advResp.Advisory.AmendedDay == nil || advResp.Advisory.AmendedDay.String() != "10" || advResp.Advisory.WithdrawnDay != nil {
		t.Fatalf("unexpected amended advisory: %+v", advResp.Advisory)
	}
	// Idempotency replay & reuse check.
	resp2, b2 := env.req("POST", "/advisories/A1/amendments", env.feed, "am-10",
		`{"day":10,"ranges":[{"introduced":null,"fixed":"1.2.0"}],"severity":90}`)
	env.mustStatus(resp2, b2, http.StatusOK)
	if string(b2) != string(b) {
		t.Fatalf("idempotency mismatch: %s vs %s", string(b2), string(b))
	}
	resp, b = env.req("POST", "/advisories/A1/amendments", env.feed, "am-10", `{"day":10,"severity":80}`)
	env.mustStatus(resp, b, http.StatusConflict)

	// Verify live exposures on day 10.
	resp, b = env.req("GET", "/exposures", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	var expResp struct {
		Exposures []ExposureView `json:"exposures"`
	}
	if err := json.Unmarshal(b, &expResp); err != nil {
		t.Fatalf("unmarshal exposures: %v", err)
	}
	if len(expResp.Exposures) != 2 {
		t.Fatalf("expected 2 exposures on day 10, got %+v", expResp.Exposures)
	}
	if expResp.Exposures[0].DeploymentID != "d1" || expResp.Exposures[0].OpenedDay.String() != "2" || expResp.Exposures[0].FixBy.String() != "9" || !expResp.Exposures[0].Overdue {
		t.Fatalf("unexpected d1 exposure on day 10: %+v", expResp.Exposures[0])
	}
	if expResp.Exposures[1].DeploymentID != "d2" || expResp.Exposures[1].OpenedDay.String() != "10" || expResp.Exposures[1].FixBy.String() != "17" || expResp.Exposures[1].Overdue {
		t.Fatalf("unexpected d2 exposure on day 10: %+v", expResp.Exposures[1])
	}

	// Verify as_of=9 STILL uses severity 50 (fix_by=92, not overdue, only d1 open).
	resp, b = env.req("GET", "/exposures?as_of=9", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if err := json.Unmarshal(b, &expResp); err != nil {
		t.Fatalf("unmarshal as_of=9: %v", err)
	}
	if len(expResp.Exposures) != 1 || expResp.Exposures[0].FixBy.String() != "92" || expResp.Exposures[0].Overdue {
		t.Fatalf("unexpected as_of=9 exposure: %+v", expResp.Exposures)
	}

	// Day 12: narrow range to >= 1.1.0 && < 1.2.0 (closes d1, keeps d2 with opened_day=10).
	resp, b = env.req("POST", "/advisories/A1/amendments", env.feed, "am-12",
		`{"day":12,"ranges":[{"introduced":"1.1.0","fixed":"1.2.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("GET", "/exposures", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if err := json.Unmarshal(b, &expResp); err != nil {
		t.Fatalf("unmarshal day 12: %v", err)
	}
	if len(expResp.Exposures) != 1 || expResp.Exposures[0].DeploymentID != "d2" || expResp.Exposures[0].OpenedDay.String() != "10" {
		t.Fatalf("expected only d2 open on day 12, got %+v", expResp.Exposures)
	}

	// Day 14: withdraw A1 -> closes d2, sets withdrawn_day=14, preserves amended_day=12.
	resp, b = env.req("POST", "/advisories/A1/withdrawal", env.feed, "wd-14", `{"day":14}`)
	env.mustStatus(resp, b, http.StatusOK)
	if err := json.Unmarshal(b, &advResp); err != nil {
		t.Fatalf("unmarshal wd: %v", err)
	}
	if advResp.Advisory.AmendedDay == nil || advResp.Advisory.AmendedDay.String() != "12" ||
		advResp.Advisory.WithdrawnDay == nil || advResp.Advisory.WithdrawnDay.String() != "14" {
		t.Fatalf("unexpected withdrawn advisory: %+v", advResp.Advisory)
	}
	resp, b = env.req("GET", "/exposures", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if err := json.Unmarshal(b, &expResp); err != nil {
		t.Fatalf("unmarshal post-wd: %v", err)
	}
	if len(expResp.Exposures) != 0 {
		t.Fatalf("expected 0 exposures after withdrawal, got %+v", expResp.Exposures)
	}

	// Subsequent amend, withdraw, and exploit (even with since < published_day) all return 409 withdrawn.
	for i, call := range []struct{ path, body string }{
		{"/advisories/A1/amendments", `{"day":15,"severity":50}`},
		{"/advisories/A1/withdrawal", `{"day":15}`},
		{"/advisories/A1/exploited", `{"day":15,"since":0}`},
	} {
		resp, b = env.req("POST", call.path, env.feed, fmt.Sprintf("post-wd-%d", i), call.body)
		env.mustStatus(resp, b, http.StatusConflict)
		var eb ErrorBody
		_ = json.Unmarshal(b, &eb)
		if eb.Error.Code != "withdrawn" {
			t.Fatalf("%s expected code withdrawn, got %s", call.path, string(b))
		}
	}

	// Even a new scan reporting vulnerable 1.1.0 on day 15 does not open an exposure for withdrawn A1.
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s-15",
		`{"day":15,"packages":[{"ecosystem":"wren","package":"libz","version":"1.1.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("GET", "/exposures", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	_ = json.Unmarshal(b, &expResp)
	if len(expResp.Exposures) != 0 {
		t.Fatalf("withdrawn advisory must never expose on subsequent scans: %+v", expResp.Exposures)
	}
}

func TestStage4ExploitsFoundLateSinceAndKnown(t *testing.T) {
	env := newTestEnv(t)
	resp, b := env.req("POST", "/_test/reset", "", "", `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0]}],
		"feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops"
	}`)
	env.mustStatus(resp, b, http.StatusNoContent)

	resp, b = env.req("POST", "/releases", env.feed, "r1", `{"package":"p","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s1", `{"day":10,"packages":[{"package":"p","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories", env.feed, "a1",
		`{"advisory_id":"A1","package":"p","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":50,"likelihood":0,"day":20}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Invalid since values -> 422.
	for i, bad := range []string{
		`{"day":30,"since":31}`,
		`{"day":30,"since":-1}`,
		`{"day":30,"since":null}`,
		`{"day":30,"since":"24"}`,
		`{"day":30,"since":24,"extra":1}`,
	} {
		resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, fmt.Sprintf("bad-ex-%d", i), bad)
		env.mustStatus(resp, b, http.StatusUnprocessableEntity)
	}

	// since < published_day (19 < 20) -> 409 before_publication (idempotent).
	resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, "bp-1", `{"day":30,"since":19}`)
	env.mustStatus(resp, b, http.StatusConflict)
	var eb ErrorBody
	_ = json.Unmarshal(b, &eb)
	if eb.Error.Code != "before_publication" {
		t.Fatalf("expected before_publication, got %s", string(b))
	}
	resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, "bp-1", `{"day":30,"since":19}`)
	env.mustStatus(resp, b, http.StatusConflict)

	// Accept exploit flag on day 30 with since=24.
	resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, "ex-30", `{"day":30,"since":24}`)
	env.mustStatus(resp, b, http.StatusOK)
	var advResp struct {
		Advisory AdvisoryView `json:"advisory"`
	}
	_ = json.Unmarshal(b, &advResp)
	if advResp.Advisory.ExploitedDay == nil || advResp.Advisory.ExploitedDay.String() != "24" {
		t.Fatalf("expected exploited_day=24, got %+v", advResp.Advisory)
	}
	// Idempotency distinguishes omitted since vs explicit since.
	resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, "ex-30", `{"day":30}`)
	env.mustStatus(resp, b, http.StatusConflict)
	_ = json.Unmarshal(b, &eb)
	if eb.Error.Code != "idempotency_key_reuse" {
		t.Fatalf("expected idempotency_key_reuse, got %s", string(b))
	}

	checkSummary := func(query string, wantExploited int, wantRisk int64) {
		t.Helper()
		r, body := env.req("GET", "/summary"+query, env.ops, "", "")
		env.mustStatus(r, body, http.StatusOK)
		var sv SummaryView
		_ = json.Unmarshal(body, &sv)
		if sv.ExploitedOpen != wantExploited || sv.Risk != wantRisk {
			t.Fatalf("/summary%s: got exploited=%d risk=%d, want exploited=%d risk=%d",
				query, sv.ExploitedOpen, sv.Risk, wantExploited, wantRisk)
		}
	}
	// Base weight = crit(2) * sev(50) = 100; exploited = 1000.
	checkSummary("?as_of=25", 1, 1000)          // known defaults to 30 -> exploited
	checkSummary("?as_of=25&known=30", 1, 1000) // known=30 includes flag -> exploited
	checkSummary("?as_of=25&known=29", 0, 100)  // known=29 excludes day 30 flag -> not exploited
	checkSummary("?as_of=23&known=30", 0, 100)  // as_of=23 < since=24 -> not exploited
	checkSummary("?as_of=24&known=30", 1, 1000) // as_of=24 == since=24 -> exploited
}

func TestStage4AcceptancesRiskOverdueAndMultiple(t *testing.T) {
	env := newTestEnv(t)
	resp, b := env.req("POST", "/_test/reset", "", "", `{
		"teams": [
			{"team_id": "t1", "token": "tok-t1"},
			{"team_id": "t2", "token": "tok-t2"}
		],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0]},
			{"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [0]}
		],
		"feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops"
	}`)
	env.mustStatus(resp, b, http.StatusNoContent)

	resp, b = env.req("POST", "/releases", env.feed, "r1", `{"package":"p","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s1", `{"day":0,"packages":[{"package":"p","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories", env.feed, "a1",
		`{"advisory_id":"A1","package":"p","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":90,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, "ex1", `{"day":0}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Auth & validation checks on POST /acceptances.
	resp, b = env.req("POST", "/acceptances", "", "k0", `{"deployment_id":"d1","advisory_id":"A1","until":20,"day":10}`)
	env.mustStatus(resp, b, http.StatusUnauthorized)
	resp, b = env.req("POST", "/acceptances", env.feed, "k0", `{"deployment_id":"d1","advisory_id":"A1","until":20,"day":10}`)
	env.mustStatus(resp, b, http.StatusForbidden)
	resp, b = env.req("POST", "/acceptances", env.scanner, "k0", `{"deployment_id":"d1","advisory_id":"A1","until":20,"day":10}`)
	env.mustStatus(resp, b, http.StatusForbidden)
	resp, b = env.req("POST", "/acceptances", "tok-t1", "k1", `{"deployment_id":"d1","advisory_id":"A1","until":9,"day":10}`)
	env.mustStatus(resp, b, http.StatusUnprocessableEntity)
	// Team t2 cannot accept d1 -> 404 not_found.
	resp, b = env.req("POST", "/acceptances", "tok-t2", "k2", `{"deployment_id":"d1","advisory_id":"A1","until":20,"day":10}`)
	env.mustStatus(resp, b, http.StatusNotFound)
	// Unknown advisory or unexposed deployment -> 409 not_exposed.
	resp, b = env.req("POST", "/acceptances", "tok-t1", "k3", `{"deployment_id":"d1","advisory_id":"NOPE","until":20,"day":10}`)
	env.mustStatus(resp, b, http.StatusConflict)
	var eb ErrorBody
	_ = json.Unmarshal(b, &eb)
	if eb.Error.Code != "not_exposed" {
		t.Fatalf("expected not_exposed, got %s", string(b))
	}
	resp, b = env.req("POST", "/acceptances", env.ops, "k4", `{"deployment_id":"d2","advisory_id":"A1","until":20,"day":10}`)
	env.mustStatus(resp, b, http.StatusConflict)

	// Team t1 accepts (d1, A1) on day 12 until 20.
	resp, b = env.req("POST", "/acceptances", "tok-t1", "acc-1", `{"deployment_id":"d1","advisory_id":"A1","until":20,"day":12}`)
	env.mustStatus(resp, b, http.StatusCreated)
	var accResp struct {
		Acceptance Acceptance `json:"acceptance"`
	}
	_ = json.Unmarshal(b, &accResp)
	if accResp.Acceptance.From.String() != "12" || accResp.Acceptance.Until.String() != "20" {
		t.Fatalf("unexpected acceptance response: %+v", accResp.Acceptance)
	}

	// Ops adds two overlapping acceptances on days 15 (until 40) and 16 (until 25).
	resp, b = env.req("POST", "/acceptances", env.ops, "acc-2", `{"deployment_id":"d1","advisory_id":"A1","until":40,"day":15}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/acceptances", env.ops, "acc-3", `{"deployment_id":"d1","advisory_id":"A1","until":25,"day":16}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Advance highest day to 45 via release so we can inspect days 11, 14, 16, 40, 41.
	resp, b = env.req("POST", "/releases", env.feed, "r45", `{"package":"p","version":"2.0.0","day":45}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Base weight on day > 7 (fix_by=7): crit(4)*sev(90)*10(exploited)*5(overdue) = 18000.
	cases := []struct {
		asOf       string
		wantUntil  string // "" = null
		wantOver   bool
		wantRisk   int64
		wantSumOvd int
	}{
		{"11", "", true, 18000, 1},
		{"12", "20", false, 0, 0},
		{"14", "20", false, 0, 0},
		{"16", "40", false, 0, 0},
		{"40", "40", false, 0, 0},
		{"41", "", true, 18000, 1},
	}
	for _, tc := range cases {
		r, body := env.req("GET", "/exposures?as_of="+tc.asOf, env.ops, "", "")
		env.mustStatus(r, body, http.StatusOK)
		var er struct {
			Exposures []ExposureView `json:"exposures"`
		}
		_ = json.Unmarshal(body, &er)
		if len(er.Exposures) != 1 {
			t.Fatalf("as_of=%s expected 1 exposure, got %+v", tc.asOf, er.Exposures)
		}
		gotUntil := ""
		if er.Exposures[0].AcceptedUntil != nil {
			gotUntil = er.Exposures[0].AcceptedUntil.String()
		}
		if gotUntil != tc.wantUntil || er.Exposures[0].Overdue != tc.wantOver || !er.Exposures[0].Exploited {
			t.Fatalf("as_of=%s exposure mismatch: got until=%q overdue=%v exploited=%v, want until=%q overdue=%v",
				tc.asOf, gotUntil, er.Exposures[0].Overdue, er.Exposures[0].Exploited, tc.wantUntil, tc.wantOver)
		}

		r, body = env.req("GET", "/summary?as_of="+tc.asOf, env.ops, "", "")
		env.mustStatus(r, body, http.StatusOK)
		var sv SummaryView
		_ = json.Unmarshal(body, &sv)
		if sv.OpenExposures != 1 || sv.ExploitedOpen != 1 || sv.Overdue != tc.wantSumOvd || sv.Risk != tc.wantRisk {
			t.Fatalf("as_of=%s summary mismatch: %+v", tc.asOf, sv)
		}
	}
}

func TestStage4LateScansMomentOrderingAndKnownHistory(t *testing.T) {
	env := newTestEnv(t)
	resp, b := env.req("POST", "/_test/reset", "", "", `{
		"teams": [{"team_id": "t1", "token": "tok-t1"}],
		"deployments": [
			{"deployment_id": "d-ext", "team_id": "t1", "criticality": 5, "windows": [0]},
			{"deployment_id": "d-int", "team_id": "t1", "criticality": 5, "windows": [0]},
			{"deployment_id": "d-same", "team_id": "t1", "criticality": 5, "windows": [0]}
		],
		"feed_token": "tok-feed", "scanner_token": "tok-scanner", "ops_token": "tok-ops"
	}`)
	env.mustStatus(resp, b, http.StatusNoContent)

	resp, b = env.req("POST", "/releases", env.feed, "r1", `{"package":"libz","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", env.feed, "r2", `{"package":"libz","version":"2.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "a1",
		`{"advisory_id":"A1","package":"libz","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":90,"likelihood":0,"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// d-int: vulnerable on day 5 and day 15 -> initially opened_day=5.
	resp, b = env.req("POST", "/deployments/d-int/scans", env.scanner, "si-5",
		`{"day":5,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// d-same: vulnerable on day 10 (arrival #1), then A2 published day 10 (arrival #2).
	resp, b = env.req("POST", "/deployments/d-same/scans", env.scanner, "ss-10a",
		`{"day":10,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories", env.feed, "a2",
		`{"advisory_id":"A2","package":"libz","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":50,"likelihood":0,"day":10}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// d-ext: vulnerable on day 15 -> initially opened_day=15.
	resp, b = env.req("POST", "/deployments/d-ext/scans", env.scanner, "se-15",
		`{"day":15,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d-int/scans", env.scanner, "si-15",
		`{"day":15,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Publish a release app@1.0.0 requiring libz on day 20 (highest_accepted_day = 20).
	resp, b = env.req("POST", "/releases", env.feed, "r-app-20",
		`{"package":"app","version":"1.0.0","day":20,"requires":[{"package":"libz","range":{"introduced":"1.0.0","fixed":null}}]}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Late scan boundary check: H=20 -> day 5 (20-15) is 409 stale_time, day 6 (20-14) is allowed!
	resp, b = env.req("POST", "/deployments/d-ext/scans", env.scanner, "se-too-old",
		`{"day":5,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusConflict)
	var eb ErrorBody
	_ = json.Unmarshal(b, &eb)
	if eb.Error.Code != "stale_time" {
		t.Fatalf("expected stale_time for H-15 scan, got %s", string(b))
	}
	// Non-scan endpoint at H-1 is still 409 stale_time.
	resp, b = env.req("POST", "/releases", env.feed, "r-stale", `{"package":"libz","version":"3.0.0","day":19}`)
	env.mustStatus(resp, b, http.StatusConflict)

	// Late scan for d-ext at day 6 (H-14) referencing app@1.0.0 (published day 20!) and vulnerable libz@1.0.0:
	// 1. Must succeed (200) and return POST-APPLY current state (last_scan_day=15, packages=[libz@1.0.0], NOT app@1.0.0!).
	// 2. Must extend d-ext/A1 opened_day backward from 15 to 6!
	// 3. On as_of=6 (and as_of=6&known=20), d-ext runs app@1.0.0 + libz@1.0.0 so via=["app"]!
	// 4. On as_of=6&known=19, late scan was NOT known yet -> d-ext has no exposure!
	resp, b = env.req("POST", "/deployments/d-ext/scans", env.scanner, "se-6",
		`{"day":6,"packages":[{"package":"app","version":"1.0.0"},{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	var depResp struct {
		Deployment DeploymentView `json:"deployment"`
	}
	_ = json.Unmarshal(b, &depResp)
	if depResp.Deployment.LastScanDay == nil || depResp.Deployment.LastScanDay.String() != "15" || len(depResp.Deployment.Packages) != 1 {
		t.Fatalf("late scan must return current post-apply deployment state (day 15, 1 pkg), got %+v", depResp.Deployment)
	}

	// Late clean scan for d-int at day 10 -> interrupts exposure -> opened_day moves from 5 to 15!
	resp, b = env.req("POST", "/deployments/d-int/scans", env.scanner, "si-10-clean",
		`{"day":10,"packages":[{"package":"libz","version":"2.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Late clean scan for d-same at day 10 (after day 10 arrival #1 & A2) -> closes both A1 and A2 on d-same!
	resp, b = env.req("POST", "/deployments/d-same/scans", env.scanner, "ss-10-clean",
		`{"day":10,"packages":[{"package":"libz","version":"2.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Check live exposures: d-ext/A1 opened_day=6, d-ext/A2 opened_day=10, d-int/A1 opened_day=15, d-int/A2 opened_day=15, d-same none!
	resp, b = env.req("GET", "/exposures", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	var expResp struct {
		Exposures []ExposureView `json:"exposures"`
	}
	_ = json.Unmarshal(b, &expResp)
	gotOpened := make(map[string]string)
	for _, e := range expResp.Exposures {
		gotOpened[e.DeploymentID+"/"+e.AdvisoryID] = e.OpenedDay.String()
	}
	wantOpened := map[string]string{
		"d-ext/A1": "6",
		"d-ext/A2": "10",
		"d-int/A1": "15",
		"d-int/A2": "15",
	}
	if len(gotOpened) != len(wantOpened) {
		t.Fatalf("live exposures mismatch: got %v, want %v", gotOpened, wantOpened)
	}
	for k, w := range wantOpened {
		if gotOpened[k] != w {
			t.Fatalf("live %s opened_day=%q, want %q", k, gotOpened[k], w)
		}
	}

	// Verify as_of=6&known=20 vs as_of=6&known=19 vs GET /deployments/d-ext?as_of=6.
	resp, b = env.req("GET", "/exposures?deployment_id=d-ext&as_of=6&known=20", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	_ = json.Unmarshal(b, &expResp)
	if len(expResp.Exposures) != 1 || len(expResp.Exposures[0].Via) != 1 || expResp.Exposures[0].Via[0] != "app" {
		t.Fatalf("as_of=6&known=20 expected d-ext/A1 via=[app], got %+v", expResp.Exposures)
	}
	resp, b = env.req("GET", "/exposures?deployment_id=d-ext&as_of=6&known=19", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	_ = json.Unmarshal(b, &expResp)
	if len(expResp.Exposures) != 0 {
		t.Fatalf("as_of=6&known=19 must NOT see day-20 late scan, got %+v", expResp.Exposures)
	}
	resp, b = env.req("GET", "/deployments/d-ext?as_of=6", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	_ = json.Unmarshal(b, &depResp)
	if depResp.Deployment.LastScanDay == nil || depResp.Deployment.LastScanDay.String() != "6" || len(depResp.Deployment.Packages) != 2 {
		t.Fatalf("GET /deployments/d-ext?as_of=6 expected day 6 with 2 pkgs, got %+v", depResp.Deployment)
	}

	// Verify known query parameter validation errors -> 422.
	for _, q := range []string{
		"?known=20",
		"?as_of=10&known=9",
		"?as_of=10&known=21",
		"?as_of=10&known=abc",
		"?as_of=10&known=15&known=16",
	} {
		resp, b = env.req("GET", "/exposures"+q, env.ops, "", "")
		env.mustStatus(resp, b, http.StatusUnprocessableEntity)
		resp, b = env.req("GET", "/summary"+q, env.ops, "", "")
		env.mustStatus(resp, b, http.StatusUnprocessableEntity)
	}
}
