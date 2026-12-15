package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestStage3ReleaseRequiresValidationAndIdempotency(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Omitted requires -> response includes "requires":[]
	resp, b := env.req("POST", "/releases", env.feed, "req-omit", `{"package":"libz","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	wantOmit := `{"release":{"ecosystem":"plain","package":"libz","version":"1.0.0","day":0,"requires":[]}}`
	if string(b) != wantOmit {
		t.Fatalf("release response mismatch:\ngot:  %s\nwant: %s", string(b), wantOmit)
	}

	// Reusing same key with explicit "requires":[] -> 409 idempotency_key_reuse!
	resp, b = env.req("POST", "/releases", env.feed, "req-omit", `{"package":"libz","version":"1.0.0","day":0,"requires":[]}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "idempotency_key_reuse")

	// Valid release with requires in wren (referencing unreleased packages, preserving order)
	resp, b = env.req("POST", "/releases", env.feed, "req-valid", `{
		"ecosystem":"wren","package":"app","version":"2.1.0","day":1,
		"requires":[
			{"package":"libz","range":{"introduced":"1.2.0","fixed":"2.0.0"}},
			{"package":"auth","range":{"introduced":null,"fixed":null}}
		]
	}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"requires":[{"package":"libz","range":{"introduced":"1.2.0","fixed":"2.0.0"}},{"package":"auth","range":{"introduced":null,"fixed":null}}]`) {
		t.Fatalf("unexpected requires response: %s", string(b))
	}

	// Validation rejections (422): null, >10 items, self-req, duplicate pkg, invalid range, unknown key
	elevenReqs := make([]string, 11)
	for i := 0; i < 11; i++ {
		elevenReqs[i] = fmt.Sprintf(`{"package":"p%d","range":{"introduced":null,"fixed":null}}`, i)
	}
	badBodies := []string{
		`{"package":"a","version":"1.0.0","day":1,"requires":null}`,
		`{"package":"a","version":"1.0.0","day":1,"requires":"bad"}`,
		`{"package":"a","version":"1.0.0","day":1,"requires":[` + strings.Join(elevenReqs, ",") + `]}`,
		`{"package":"a","version":"1.0.0","day":1,"requires":[{"package":"a","range":{"introduced":null,"fixed":null}}]}`,
		`{"package":"a","version":"1.0.0","day":1,"requires":[{"package":"b","range":{"introduced":null,"fixed":null}},{"package":"b","range":{"introduced":null,"fixed":null}}]}`,
		`{"ecosystem":"heron","package":"a","version":"1.0","day":1,"requires":[{"package":"b","range":{"introduced":"2.0","fixed":"2.0.0"}}]}`,
		`{"package":"a","version":"1.0.0","day":1,"requires":[{"package":"b","range":{"introduced":null,"fixed":null},"extra":1}]}`,
	}
	for _, bad := range badBodies {
		resp, b = env.req("POST", "/releases", env.feed, "req-bad", bad)
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	}

	// Scans do NOT reject broken requirements (app@2.1.0 requires libz and auth, neither installed on d1)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "sc-broken-req",
		`{"day":2,"packages":[{"ecosystem":"wren","package":"app","version":"2.1.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
}

func TestStage3TopLevelViaGraphAndCycles(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Build a rich wren dependency graph on d1:
	//   web -> api -> libz  (note: api requires libz [2.0.0, 3.0.0), but d1 runs libz@1.0.0 — edge STILL counts for via!)
	//   worker -> libz
	//   entry -> cyc-a -> cyc-b -> cyc-a
	//   iso-a -> iso-b -> iso-a (pure cycle, NO top-level entry -> via: [])
	// And a crane package crane/libz (separate ecosystem -> top-level itself, via: ["libz"]).
	rels := []string{
		`{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0}`,
		`{"ecosystem":"wren","package":"api","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"2.0.0","fixed":"3.0.0"}},{"package":"uninstalled","range":{"introduced":null,"fixed":null}}]}`,
		`{"ecosystem":"wren","package":"web","version":"1.0.0","day":0,"requires":[{"package":"api","range":{"introduced":"1.0.0","fixed":null}}]}`,
		`{"ecosystem":"wren","package":"worker","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.0.0","fixed":null}}]}`,
		`{"ecosystem":"wren","package":"entry","version":"1.0.0","day":0,"requires":[{"package":"cyc-a","range":{"introduced":null,"fixed":null}}]}`,
		`{"ecosystem":"wren","package":"cyc-a","version":"1.0.0","day":0,"requires":[{"package":"cyc-b","range":{"introduced":null,"fixed":null}}]}`,
		`{"ecosystem":"wren","package":"cyc-b","version":"1.0.0","day":0,"requires":[{"package":"cyc-a","range":{"introduced":null,"fixed":null}}]}`,
		`{"ecosystem":"wren","package":"iso-a","version":"1.0.0","day":0,"requires":[{"package":"iso-b","range":{"introduced":null,"fixed":null}}]}`,
		`{"ecosystem":"wren","package":"iso-b","version":"1.0.0","day":0,"requires":[{"package":"iso-a","range":{"introduced":null,"fixed":null}}]}`,
		`{"ecosystem":"crane","package":"libz","version":"1.0","day":0}`,
	}
	for i, r := range rels {
		resp, b := env.req("POST", "/releases", env.feed, fmt.Sprintf("vr-%d", i), r)
		env.mustStatus(resp, b, http.StatusCreated)
	}

	advs := []string{
		`{"advisory_id":"A_libz","ecosystem":"wren","package":"libz","ranges":[{"introduced":null,"fixed":null}],"severity":80,"likelihood":0,"day":0}`,
		`{"advisory_id":"A_web","ecosystem":"wren","package":"web","ranges":[{"introduced":null,"fixed":null}],"severity":50,"likelihood":0,"day":0}`,
		`{"advisory_id":"A_cycb","ecosystem":"wren","package":"cyc-b","ranges":[{"introduced":null,"fixed":null}],"severity":50,"likelihood":0,"day":0}`,
		`{"advisory_id":"A_isoa","ecosystem":"wren","package":"iso-a","ranges":[{"introduced":null,"fixed":null}],"severity":50,"likelihood":0,"day":0}`,
		`{"advisory_id":"A_crane","ecosystem":"crane","package":"libz","ranges":[{"introduced":null,"fixed":null}],"severity":50,"likelihood":0,"day":0}`,
	}
	for i, a := range advs {
		resp, b := env.req("POST", "/advisories", env.feed, fmt.Sprintf("va-%d", i), a)
		env.mustStatus(resp, b, http.StatusCreated)
	}

	resp, b := env.req("POST", "/deployments/d1/scans", env.scanner, "vs-1", `{"day":1,"packages":[
		{"ecosystem":"wren","package":"libz","version":"1.0.0"},
		{"ecosystem":"wren","package":"api","version":"1.0.0"},
		{"ecosystem":"wren","package":"web","version":"1.0.0"},
		{"ecosystem":"wren","package":"worker","version":"1.0.0"},
		{"ecosystem":"wren","package":"entry","version":"1.0.0"},
		{"ecosystem":"wren","package":"cyc-a","version":"1.0.0"},
		{"ecosystem":"wren","package":"cyc-b","version":"1.0.0"},
		{"ecosystem":"wren","package":"iso-a","version":"1.0.0"},
		{"ecosystem":"wren","package":"iso-b","version":"1.0.0"},
		{"ecosystem":"crane","package":"libz","version":"1.0"}
	]}`)
	env.mustStatus(resp, b, http.StatusOK)

	resp, b = env.req("GET", "/exposures?deployment_id=d1", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	var expResp struct {
		Exposures []ExposureView `json:"exposures"`
	}
	if err := json.Unmarshal(b, &expResp); err != nil {
		t.Fatalf("unmarshal exposures: %v", err)
	}
	gotVia := map[string]string{}
	for _, e := range expResp.Exposures {
		vb, _ := json.Marshal(e.Via)
		gotVia[e.AdvisoryID] = string(vb)
	}
	wantVia := map[string]string{
		"A_libz":  `["web","worker"]`,
		"A_web":   `["web"]`,
		"A_cycb":  `["entry"]`,
		"A_isoa":  `[]`,
		"A_crane": `["libz"]`,
	}
	for id, want := range wantVia {
		if gotVia[id] != want {
			t.Errorf("via for %s: got %s, want %s", id, gotVia[id], want)
		}
	}
}

func TestStage3ReadingThePastAsOf(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Day 0: releases & advisories
	for i, r := range []string{
		`{"package":"libz","version":"1.0.0","day":0}`,
		`{"package":"libz","version":"2.0.0","day":0}`,
		`{"package":"api","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":null}}]}`,
		`{"package":"worker","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":null,"fixed":null}}]}`,
	} {
		resp, b := env.req("POST", "/releases", env.feed, fmt.Sprintf("ar-%d", i), r)
		env.mustStatus(resp, b, http.StatusCreated)
	}
	// A1 sev 95 (SLA +7), A2 sev 75 (SLA +30)
	resp, b := env.req("POST", "/advisories", env.feed, "aa1",
		`{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":95,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "aa2",
		`{"advisory_id":"A2","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":75,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Day 2: scan d1 (crit 3, windows [0,3]) with libz@1.0.0 and api@1.0.0 -> A1 fix_by=9, A2 fix_by=32, via=["api"]
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "as1",
		`{"day":2,"packages":[{"package":"libz","version":"1.0.0"},{"package":"api","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Day 5: change d1 crit 3->5, windows [1,4]; flag A1 exploited; scan d1 adding worker (via=["api","worker"])
	resp, b = env.req("POST", "/deployments/d1/changes", env.ops, "ach1", `{"day":5,"criticality":5,"windows":[1,4]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/advisories/A1/exploited", env.feed, "aex1", `{"day":5}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "as2",
		`{"day":5,"packages":[{"package":"libz","version":"1.0.0"},{"package":"api","version":"1.0.0"},{"package":"worker","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Day 12: scan d1 upgrading libz->2.0.0 (closes A1 and A2); rotate team t1 token
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "as3",
		`{"day":12,"packages":[{"package":"libz","version":"2.0.0"},{"package":"api","version":"1.0.0"},{"package":"worker","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/tokens", env.ops, "arot1", `{"team_id":"t1","token":"tok-t1-v2","day":12}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Day 15: advance day to 15
	resp, b = env.req("POST", "/releases", env.feed, "ar-15", `{"package":"other","version":"1.0.0","day":15}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Old token fails 401 even for historical as_of
	resp, b = env.req("GET", "/deployments/d1?as_of=2", env.t1, "", "")
	env.mustErrorCode(resp, b, http.StatusUnauthorized, "unauthenticated")

	// as_of=0: before first scan -> packages=[], last_scan_day=null, crit=3, windows=[0,3], summary risk=0
	resp, b = env.req("GET", "/deployments/d1?as_of=0", "tok-t1-v2", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"criticality":3`) || !strings.Contains(string(b), `"windows":[0,3]`) ||
		!strings.Contains(string(b), `"packages":[]`) || !strings.Contains(string(b), `"last_scan_day":null`) {
		t.Fatalf("unexpected deployment as_of=0: %s", string(b))
	}
	resp, b = env.req("GET", "/summary?as_of=0", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if string(b) != `{"day":0,"open_exposures":0,"overdue":0,"exploited_open":0,"risk":0}` {
		t.Fatalf("unexpected summary as_of=0: %s", string(b))
	}

	// as_of=4: crit=3, via=["api"], not exploited, not overdue, risk=3*(95+75)=510
	resp, b = env.req("GET", "/summary?as_of=4", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if string(b) != `{"day":4,"open_exposures":2,"overdue":0,"exploited_open":0,"risk":510}` {
		t.Fatalf("unexpected summary as_of=4: %s", string(b))
	}
	resp, b = env.req("GET", "/exposures?as_of=4", "tok-t1-v2", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"via":["api"]`) || !strings.Contains(string(b), `"exploited":false`) {
		t.Fatalf("unexpected exposures as_of=4: %s", string(b))
	}

	// as_of=9 (== fix_by of A1): crit=5, exploited=true, overdue=false, via=["api","worker"], risk=5*95*10 + 5*75 = 5125
	resp, b = env.req("GET", "/summary?as_of=9", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if string(b) != `{"day":9,"open_exposures":2,"overdue":0,"exploited_open":1,"risk":5125}` {
		t.Fatalf("unexpected summary as_of=9: %s", string(b))
	}

	// as_of=10 (> fix_by=9): A1 is BOTH exploited (10x) AND overdue (5x)! risk = 5*95*50 + 5*75 = 24125
	resp, b = env.req("GET", "/summary?as_of=10", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if string(b) != `{"day":10,"open_exposures":2,"overdue":1,"exploited_open":1,"risk":24125}` {
		t.Fatalf("unexpected summary as_of=10: %s", string(b))
	}
	resp, b = env.req("GET", "/exposures?as_of=10", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"via":["api","worker"]`) || !strings.Contains(string(b), `"overdue":true`) || !strings.Contains(string(b), `"exploited":true`) {
		t.Fatalf("unexpected exposures as_of=10: %s", string(b))
	}

	// as_of=12: exposures closed, last_scan_day=12
	resp, b = env.req("GET", "/summary?as_of=12", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if string(b) != `{"day":12,"open_exposures":0,"overdue":0,"exploited_open":0,"risk":0}` {
		t.Fatalf("unexpected summary as_of=12: %s", string(b))
	}

	// Invalid as_of -> 422; check order: unknown deployment_id gives 404 before invalid as_of gives 422
	for _, q := range []string{"as_of=-1", "as_of=16", "as_of=abc", "as_of=", "as_of=1&as_of=2"} {
		resp, b = env.req("GET", "/summary?"+q, env.ops, "", "")
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
		resp, b = env.req("GET", "/exposures?"+q, env.ops, "", "")
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
		resp, b = env.req("GET", "/deployments/d1?"+q, env.ops, "", "")
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	}
	resp, b = env.req("GET", "/exposures?deployment_id=unknown&as_of=999", env.ops, "", "")
	env.mustErrorCode(resp, b, http.StatusNotFound, "not_found")
	resp, b = env.req("GET", "/deployments/unknown?as_of=999", env.ops, "", "")
	env.mustErrorCode(resp, b, http.StatusNotFound, "not_found")
}

func TestStage3ImportFromStage2AndMinAsOfDay(t *testing.T) {
	// Genuine Stage 2 export containing BOTH an origin_stage=1 prefix AND native Stage 2 events up to day 7.
	s1RelResp := `{"release":{"package":"plainpkg","version":"1.0.0","day":1}}`
	s2Rel1Resp := `{"release":{"ecosystem":"heron","package":"libz","version":"1.0","day":2}}`
	s2Rel2Resp := `{"release":{"ecosystem":"heron","package":"libz","version":"2.0","day":2}}`
	s2AdvResp := `{"advisory":{"advisory_id":"AH","ecosystem":"heron","package":"libz","ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":80,"likelihood":0,"published_day":3,"exploited_day":null}}`
	s2ScanResp := `{"deployment":{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3],"packages":[{"ecosystem":"heron","package":"libz","version":"1.0.0"}],"last_scan_day":4}}`
	s2PlanResp := `{"plan":{"day":7,"slots":1,"upgrades":[{"deployment_id":"d1","ecosystem":"heron","package":"libz","version":"2.0"}]}}`

	s2Doc := `{
		"schema": "exposure-stage-2-v1",
		"events": [
			{
				"type": "reset",
				"reset": {
					"teams": [{"team_id": "t1", "token": "tt1"}],
					"deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
					"feed_token": "ft", "scanner_token": "st", "ops_token": "ot"
				}
			},
			{
				"type": "release_published",
				"origin_stage": 1,
				"release_published": {"ecosystem": "plain", "package": "plainpkg", "version": "1.0.0", "day": 1},
				"idempotency": {
					"caller_id": "feed", "key": "s1-r1", "path": "/releases",
					"canonical_body": "{\"day\":1,\"package\":\"plainpkg\",\"version\":\"1.0.0\"}",
					"status": 201, "response_json": ` + s1RelResp + `
				}
			},
			{
				"type": "release_published",
				"release_published": {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 2},
				"idempotency": {
					"caller_id": "feed", "key": "s2-r1", "path": "/releases",
					"canonical_body": "{\"day\":2,\"ecosystem\":\"heron\",\"package\":\"libz\",\"version\":\"1.0\"}",
					"status": 201, "response_json": ` + s2Rel1Resp + `
				}
			},
			{
				"type": "release_published",
				"release_published": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2},
				"idempotency": {
					"caller_id": "feed", "key": "s2-r2", "path": "/releases",
					"canonical_body": "{\"day\":2,\"ecosystem\":\"heron\",\"package\":\"libz\",\"version\":\"2.0\"}",
					"status": 201, "response_json": ` + s2Rel2Resp + `
				}
			},
			{
				"type": "advisory_published",
				"advisory_published": {
					"advisory_id": "AH", "ecosystem": "heron", "package": "libz",
					"ranges": [{"introduced": "1.0", "fixed": "2.0"}],
					"severity": 80, "likelihood": 0, "day": 3
				},
				"idempotency": {
					"caller_id": "feed", "key": "s2-a1", "path": "/advisories",
					"canonical_body": "{\"advisory_id\":\"AH\",\"day\":3,\"ecosystem\":\"heron\",\"likelihood\":0,\"package\":\"libz\",\"ranges\":[{\"fixed\":\"2.0\",\"introduced\":\"1.0\"}],\"severity\":80}",
					"status": 201, "response_json": ` + s2AdvResp + `
				}
			},
			{
				"type": "scan_reported",
				"scan_reported": {
					"deployment_id": "d1", "day": 4,
					"packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]
				},
				"idempotency": {
					"caller_id": "scanner", "key": "s2-sc1", "path": "/deployments/d1/scans",
					"canonical_body": "{\"day\":4,\"packages\":[{\"ecosystem\":\"heron\",\"package\":\"libz\",\"version\":\"1.0.0\"}]}",
					"status": 200, "response_json": ` + s2ScanResp + `
				}
			},
			{
				"type": "plan_created",
				"plan_created": {
					"day": 7, "slots": 1,
					"upgrades": [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"}]
				},
				"idempotency": {
					"caller_id": "ops", "key": "s2-p7", "path": "/plans",
					"canonical_body": "{\"day\":7,\"slots\":1}",
					"status": 201, "response_json": ` + s2PlanResp + `
				}
			}
		]
	}`

	env := newTestEnv(t)
	env.defaultReset()

	// Corrupted Stage 2 plan (empty upgrades when 2.0 fixes AH) -> 422!
	corruptS2 := strings.Replace(s2Doc,
		`"upgrades": [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"}]`,
		`"upgrades": []`, 1)
	corruptS2 = strings.Replace(corruptS2,
		`"upgrades":[{"deployment_id":"d1","ecosystem":"heron","package":"libz","version":"2.0"}]`,
		`"upgrades":[]`, 1)
	resp, b := env.req("POST", "/_test/import", "", "", corruptS2)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// Import valid Stage 2 export -> 204!
	resp, b = env.req("POST", "/_test/import", "", "", s2Doc)
	env.mustStatus(resp, b, http.StatusNoContent)

	// min_as_of_day is 7: as_of=6 -> 422, as_of=7 -> 200!
	resp, b = env.req("GET", "/summary?as_of=6", "ot", "", "")
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	resp, b = env.req("GET", "/exposures?as_of=6", "ot", "", "")
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	resp, b = env.req("GET", "/deployments/d1?as_of=6", "ot", "", "")
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	resp, b = env.req("GET", "/summary?as_of=7", "ot", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"day":7`) || !strings.Contains(string(b), `"open_exposures":1`) {
		t.Fatalf("unexpected summary as_of=7: %s", string(b))
	}
	resp, b = env.req("GET", "/exposures?as_of=7", "ot", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"via":["libz"]`) {
		t.Fatalf("expected via:[libz] on imported Stage 2 exposure, got %s", string(b))
	}

	// Continue in Stage 3 with a requires-bearing release on day 10
	resp, s3RelResp := env.req("POST", "/releases", "ft", "s3-r1",
		`{"ecosystem":"heron","package":"app","version":"1.0","day":10,"requires":[{"package":"libz","range":{"introduced":"1.0","fixed":null}}]}`)
	env.mustStatus(resp, s3RelResp, http.StatusCreated)

	checkAllReplays := func(target *testEnv, label string) {
		t.Helper()
		// Stage 1 pre-export replay (NO ecosystem, NO requires!)
		r, body := target.req("POST", "/releases", "ft", "s1-r1", `{"package":"plainpkg","version":"1.0.0","day":1}`)
		target.mustStatus(r, body, http.StatusCreated)
		if string(body) != s1RelResp {
			t.Fatalf("%s: s1-r1 mismatch:\ngot:  %s\nwant: %s", label, string(body), s1RelResp)
		}
		// Stage 2 pre-export replay (WITH ecosystem, NO requires!)
		r, body = target.req("POST", "/releases", "ft", "s2-r1", `{"ecosystem":"heron","package":"libz","version":"1.0","day":2}`)
		target.mustStatus(r, body, http.StatusCreated)
		if string(body) != s2Rel1Resp {
			t.Fatalf("%s: s2-r1 mismatch:\ngot:  %s\nwant: %s", label, string(body), s2Rel1Resp)
		}
		// Stage 2 plan replay
		r, body = target.req("POST", "/plans", "ot", "s2-p7", `{"day":7,"slots":1}`)
		target.mustStatus(r, body, http.StatusCreated)
		if string(body) != s2PlanResp {
			t.Fatalf("%s: s2-p7 mismatch:\ngot:  %s\nwant: %s", label, string(body), s2PlanResp)
		}
		// Stage 3 release replay (WITH ecosystem AND requires!)
		r, body = target.req("POST", "/releases", "ft", "s3-r1",
			`{"ecosystem":"heron","package":"app","version":"1.0","day":10,"requires":[{"package":"libz","range":{"introduced":"1.0","fixed":null}}]}`)
		target.mustStatus(r, body, http.StatusCreated)
		if !bytes.Equal(body, s3RelResp) {
			t.Fatalf("%s: s3-r1 mismatch", label)
		}
		// min_as_of_day = 7 still enforced
		r, body = target.req("GET", "/summary?as_of=6", "ot", "", "")
		target.mustErrorCode(r, body, http.StatusUnprocessableEntity, "validation_failed")
		r, body = target.req("GET", "/summary?as_of=8", "ot", "", "")
		target.mustStatus(r, body, http.StatusOK)
	}

	checkAllReplays(env, "after s2 import + s3 release")

	// Restart Stage 3 -> min_as_of_day and all 3 stages' exact idempotency replays survive!
	env.restart()
	checkAllReplays(env, "after s3 restart")

	// Export Stage 3 -> verify tampering min_as_of_day fails 422, valid export re-imports cleanly into fresh Stage 3!
	resp, s3Export := env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(resp, s3Export, http.StatusOK)
	if !strings.Contains(string(s3Export), `"schema":"exposure-stage-4-v1"`) || !strings.Contains(string(s3Export), `"min_as_of_day":7`) || !strings.Contains(string(s3Export), `"min_known_day":7`) {
		t.Fatalf("unexpected Stage 4 export header: %s", string(s3Export))
	}

	tamperedMin := strings.Replace(string(s3Export), `"min_as_of_day":7`, `"min_as_of_day":0`, 1)
	env2 := newTestEnv(t)
	resp, b = env2.req("POST", "/_test/import", "", "", tamperedMin)
	env2.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	resp, b = env2.req("POST", "/_test/import", "", "", string(s3Export))
	env2.mustStatus(resp, b, http.StatusNoContent)
	checkAllReplays(env2, "after s3 re-export/re-import")
}
