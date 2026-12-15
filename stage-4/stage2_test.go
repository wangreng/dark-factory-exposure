package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestEcosystemVersionsAndEquivalence(t *testing.T) {
	// 1. Valid orderings per ecosystem (strictly ascending groups; items in same subslice are equivalent!)
	cases := []struct {
		eco    string
		groups [][]string
		bad    []string
	}{
		{
			eco: EcoPlain,
			groups: [][]string{
				{"0.0.0"},
				{"0.0.1"},
				{"1.9.0"},
				{"1.10.0"},
				{"999999999.999999999.999999999"},
			},
			bad: []string{"", "1.0", "01.0.0", "1.0.0-rc1", "1000000000.0.0", strings.Repeat("1", 65)},
		},
		{
			eco: EcoWren,
			groups: [][]string{
				{"1.0.0-alpha"},
				{"1.0.0-alpha.1"},
				{"1.0.0-beta"},
				{"1.0.0-rc.1", "1.0.0-rc.1+build.9", "1.0.0-rc.1+001"},
				{"1.0.0-rc.2"},
				{"1.0.0-rc.10"},
				{"1.0.0-1"}, // numeric > alphanumeric in wren!
				{"1.0.0-2"},
				{"1.0.0-10"},
				{"1.0.0", "1.0.0+exp.7", "1.0.0+0000000000001"},
				{"1.0.1-0"},
			},
			bad: []string{
				"", "1.0", "1.0.0-", "1.0.0+", "1.0.0-a..b", "1.0.0+a..b",
				"1.0.0-01", "1.0.0-1000000000", "1.0.0+a+b", "1.0.0-a_b",
				"1.0.0-" + strings.Repeat("a", 60),
			},
		},
		{
			eco: EcoHeron,
			groups: [][]string{
				{"0.1"},
				{"1.0.dev0"},
				{"1.0.dev1"},
				{"1.0a0"},
				{"1.0a1"},
				{"1.0b0"},
				{"1.0rc0"},
				{"1.0", "1.0.0", "0!1", "0!1.0.0.0.0"},
				{"1.0.post0"},
				{"1.0.post1"},
				{"2.0", "2.0.0"},
				{"1!0.1"},
				{"1!0.3"},
			},
			bad: []string{
				"", "1.2.3.4.5.6", "1.0a1.post1", "1.0.rc1", "01!1.0",
				"1.0a01", "1.0rc", ".post1", "1!2!3", "1.0-rc1",
			},
		},
		{
			eco: EcoCrane,
			groups: [][]string{
				{"0:0.9~~"},
				{"0.9~"},
				{"0.9~rc1"},
				{"0.9~rc2"},
				{"0.9", "0:0.9-0", "0:00.09-00"},
				{"0.9-1"},
				{"0.9-10"},
				{"1"},
				{"1a", "1a0", "01a00", "0:1a-0"},
				{"1.0~"},
				{"1.0", "1.0-0"},
				{"1.0A"},
				{"1.0a", "1.0a0", "1.0a00", "01.0a0"},
				{"1.0.1"},
				{"1.0+dfsg.1"},
				{"2:0.9~rc1-1"},
			},
			bad: []string{
				"", "a1.0", "1.0-", "1.0-1-2", "01:1.0", "1:2:3",
				"1.0000000001", "1.0-0000000001", "1.0_1", strings.Repeat("1", 65),
			},
		},
	}

	for _, tc := range cases {
		for _, bad := range tc.bad {
			if _, ok := ParseEcoVersion(tc.eco, bad); ok {
				t.Errorf("%s: expected invalid version %q to be rejected", tc.eco, bad)
			}
		}
		parsed := make([][]EcoVersion, len(tc.groups))
		for gi, grp := range tc.groups {
			for _, raw := range grp {
				v, ok := ParseEcoVersion(tc.eco, raw)
				if !ok {
					t.Fatalf("%s: failed to parse valid version %q", tc.eco, raw)
				}
				parsed[gi] = append(parsed[gi], v)
			}
		}
		for i := range parsed {
			for _, a := range parsed[i] {
				for j := range parsed {
					for _, b := range parsed[j] {
						cmp := a.Compare(b)
						if i == j {
							if cmp != 0 {
								t.Errorf("%s: expected %q == %q, got cmp=%d", tc.eco, a.Raw, b.Raw, cmp)
							}
							if a.Canonical != b.Canonical {
								t.Errorf("%s: expected canonical(%q)==canonical(%q), got %q vs %q", tc.eco, a.Raw, b.Raw, a.Canonical, b.Canonical)
							}
						} else if i < j {
							if cmp >= 0 {
								t.Errorf("%s: expected %q < %q, got cmp=%d", tc.eco, a.Raw, b.Raw, cmp)
							}
							if a.Canonical == b.Canonical {
								t.Errorf("%s: non-equal %q and %q share canonical %q", tc.eco, a.Raw, b.Raw, a.Canonical)
							}
						} else {
							if cmp <= 0 {
								t.Errorf("%s: expected %q > %q, got cmp=%d", tc.eco, a.Raw, b.Raw, cmp)
							}
						}
					}
				}
			}
		}
	}
}

func TestEcosystemIsolationSortingAndFiltering(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Publish libz in all 4 ecosystems (omitting ecosystem defaults to plain).
	resp, b := env.req("POST", "/releases", env.feed, "r-plain", `{"package":"libz","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"ecosystem":"plain"`) {
		t.Fatalf("expected ecosystem:plain in release response, got %s", string(b))
	}
	// Reusing key "r-plain" with explicit "ecosystem":"plain" must be 409 idempotency_key_reuse!
	resp, b = env.req("POST", "/releases", env.feed, "r-plain", `{"ecosystem":"plain","package":"libz","version":"1.0.0","day":0}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "idempotency_key_reuse")

	resp, b = env.req("POST", "/releases", env.feed, "r-wren", `{"ecosystem":"wren","package":"libz","version":"1.0.0-alpha","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", env.feed, "r-heron", `{"ecosystem":"heron","package":"libz","version":"2.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	// Equivalent heron version 2.0.0 -> 409 already_released!
	resp, b = env.req("POST", "/releases", env.feed, "r-heron-dup", `{"ecosystem":"heron","package":"libz","version":"2.0.0","day":0}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "already_released")
	resp, b = env.req("POST", "/releases", env.feed, "r-crane", `{"ecosystem":"crane","package":"libz","version":"1a","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	// Equivalent crane version 1a0 -> 409 already_released!
	resp, b = env.req("POST", "/releases", env.feed, "r-crane-dup", `{"ecosystem":"crane","package":"libz","version":"1a0","day":0}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "already_released")

	// Invalid/null ecosystem rejected with 422
	for _, bad := range []string{
		`{"ecosystem":"unknown","package":"libz","version":"1.0.0","day":0}`,
		`{"ecosystem":null,"package":"libz","version":"1.0.0","day":0}`,
		`{"ecosystem":"","package":"libz","version":"1.0.0","day":0}`,
	} {
		resp, b = env.req("POST", "/releases", env.feed, "r-bad-eco", bad)
		env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	}

	// Range with equal heron versions (2.0 == 2.0.0) -> 422
	resp, b = env.req("POST", "/advisories", env.feed, "a-eq",
		`{"advisory_id":"AEQ","ecosystem":"heron","package":"libz","ranges":[{"introduced":"2.0","fixed":"2.0.0"}],"severity":50,"likelihood":0,"day":0}`)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// Publish advisories in wren, heron, and crane
	resp, b = env.req("POST", "/advisories", env.feed, "a-wren",
		`{"advisory_id":"AW","ecosystem":"wren","package":"libz","ranges":[{"introduced":"1.0.0-alpha","fixed":"1.0.0-1"}],"severity":80,"likelihood":0,"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "a-heron",
		`{"advisory_id":"AH","ecosystem":"heron","package":"libz","ranges":[{"introduced":"2.0.0","fixed":"3.0"}],"severity":70,"likelihood":0,"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "a-crane",
		`{"advisory_id":"AC","ecosystem":"crane","package":"libz","ranges":[{"introduced":"1a00","fixed":"2.0"}],"severity":60,"likelihood":0,"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Scan d1 running all 4 ecosystems of libz simultaneously using alternate equivalent spellings!
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "sc-all", `{"day":2,"packages":[
		{"ecosystem":"wren","package":"libz","version":"1.0.0-alpha+build9"},
		{"package":"libz","version":"1.0.0"},
		{"ecosystem":"heron","package":"libz","version":"2.0.0"},
		{"ecosystem":"crane","package":"libz","version":"1a0"}
	]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Verify deployment packages sorted by (ecosystem ASC, package ASC): crane, heron, plain, wren
	// and versions preserved as latest scan wrote them!
	var depResp struct {
		Deployment DeploymentView `json:"deployment"`
	}
	if err := json.Unmarshal(b, &depResp); err != nil {
		t.Fatalf("unmarshal dep: %v", err)
	}
	if len(depResp.Deployment.Packages) != 4 ||
		depResp.Deployment.Packages[0].Ecosystem != EcoCrane || depResp.Deployment.Packages[0].Version != "1a0" ||
		depResp.Deployment.Packages[1].Ecosystem != EcoHeron || depResp.Deployment.Packages[1].Version != "2.0.0" ||
		depResp.Deployment.Packages[2].Ecosystem != EcoPlain || depResp.Deployment.Packages[2].Version != "1.0.0" ||
		depResp.Deployment.Packages[3].Ecosystem != EcoWren || depResp.Deployment.Packages[3].Version != "1.0.0-alpha+build9" {
		t.Fatalf("unexpected deployment packages ordering/spellings: %+v", depResp.Deployment.Packages)
	}

	// GET /exposures?ecosystem=heron returns only AH with version "2.0.0" (scan spelling)
	resp, b = env.req("GET", "/exposures?ecosystem=heron", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	var expResp struct {
		Exposures []ExposureView `json:"exposures"`
		HasMore   bool           `json:"has_more"`
	}
	_ = json.Unmarshal(b, &expResp)
	if len(expResp.Exposures) != 1 || expResp.Exposures[0].AdvisoryID != "AH" ||
		expResp.Exposures[0].Ecosystem != EcoHeron || expResp.Exposures[0].Version != "2.0.0" {
		t.Fatalf("unexpected heron exposures: %+v", expResp.Exposures)
	}

	// Invalid / empty ecosystem query param -> 422
	resp, b = env.req("GET", "/exposures?ecosystem=bad", env.ops, "", "")
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	resp, b = env.req("GET", "/exposures?ecosystem=", env.ops, "", "")
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	// Check order: unknown deployment_id gives 404 before invalid ecosystem gives 422
	resp, b = env.req("GET", "/exposures?deployment_id=nope&ecosystem=bad", env.ops, "", "")
	env.mustErrorCode(resp, b, http.StatusNotFound, "not_found")
}

func TestYanksLifecycleAndValidation(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Auth: non-feed -> 403
	resp, b := env.req("POST", "/yanks", env.ops, "y0", `{"package":"libz","version":"1.0.0","day":0}`)
	env.mustErrorCode(resp, b, http.StatusForbidden, "forbidden")

	// Publish heron 1.0 and 2.0
	resp, b = env.req("POST", "/releases", env.feed, "r1", `{"ecosystem":"heron","package":"libz","version":"1.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", env.feed, "r2", `{"ecosystem":"heron","package":"libz","version":"2.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Yank unreleased version -> 409 unknown_release
	resp, b = env.req("POST", "/yanks", env.feed, "y-unrel", `{"ecosystem":"heron","package":"libz","version":"3.0","day":1}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "unknown_release")

	// Yank 2.0 using equivalent spelling 2.0.0 -> 200 with originally released text "2.0"!
	resp, yankResp := env.req("POST", "/yanks", env.feed, "y-20", `{"ecosystem":"heron","package":"libz","version":"2.0.0","day":2}`)
	env.mustStatus(resp, yankResp, http.StatusOK)
	wantYank := `{"yank":{"ecosystem":"heron","package":"libz","version":"2.0","day":2}}`
	if string(yankResp) != wantYank {
		t.Fatalf("yank response mismatch:\ngot:  %s\nwant: %s", string(yankResp), wantYank)
	}

	// Second yank with new key -> 409 already_yanked
	resp, b = env.req("POST", "/yanks", env.feed, "y-20-again", `{"ecosystem":"heron","package":"libz","version":"0!2","day":3}`)
	env.mustErrorCode(resp, b, http.StatusConflict, "already_yanked")

	// Idempotent replay of y-20 still returns 200!
	resp, b = env.req("POST", "/yanks", env.feed, "y-20", `{"ecosystem":"heron","package":"libz","version":"2.0.0","day":2}`)
	env.mustStatus(resp, b, http.StatusOK)
	if !bytes.Equal(b, yankResp) {
		t.Fatalf("yank replay mismatch: got %s, want %s", string(b), string(yankResp))
	}

	// Scan CAN still report yanked release 2.0!
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "sc-yanked",
		`{"day":3,"packages":[{"ecosystem":"heron","package":"libz","version":"2.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Publish advisory on [1.0, 2.0) and scan d1 with 1.0 -> plan must NOT upgrade to yanked 2.0!
	resp, b = env.req("POST", "/advisories", env.feed, "adv-h",
		`{"advisory_id":"AH1","ecosystem":"heron","package":"libz","ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":90,"likelihood":0,"day":3}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "sc-10",
		`{"day":3,"packages":[{"ecosystem":"heron","package":"libz","version":"1.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)
	resp, b = env.req("POST", "/plans", env.ops, "p-yank", `{"day":3,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"upgrades":[]`) {
		t.Fatalf("plan must not upgrade to yanked release 2.0, got %s", string(b))
	}
}

func TestFreezesLifecycleAndArbitraryPrecisionDays(t *testing.T) {
	env := newTestEnv(t)
	env.defaultReset()

	// Auth: feed & scanner -> 403
	resp, b := env.req("POST", "/freezes", env.feed, "f0", `{"deployment_id":"d1","from":1,"until":2,"day":0}`)
	env.mustErrorCode(resp, b, http.StatusForbidden, "forbidden")
	resp, b = env.req("POST", "/freezes", env.scanner, "f0s", `{"deployment_id":"d1","from":1,"until":2,"day":0}`)
	env.mustErrorCode(resp, b, http.StatusForbidden, "forbidden")

	// Validation: from < day or until < from -> 422
	resp, b = env.req("POST", "/freezes", env.ops, "f-bad1", `{"deployment_id":"d1","from":4,"until":5,"day":5}`)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	resp, b = env.req("POST", "/freezes", env.ops, "f-bad2", `{"deployment_id":"d1","from":6,"until":5,"day":5}`)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// Team t1 freezing t2's deployment d3 -> 404 (persisted under idempotency key!)
	resp, frz404 := env.req("POST", "/freezes", env.t1, "f-other", `{"deployment_id":"d3","from":5,"until":6,"day":0}`)
	env.mustErrorCode(resp, frz404, http.StatusNotFound, "not_found")
	resp, frz404Retry := env.req("POST", "/freezes", env.t1, "f-other", `{"deployment_id":"d3","from":5,"until":6,"day":0}`)
	env.mustErrorCode(resp, frz404Retry, http.StatusNotFound, "not_found")
	if !bytes.Equal(frz404, frz404Retry) {
		t.Fatalf("freeze 404 replay mismatch")
	}

	// Setup exposure on d1 (windows [0, 3])
	resp, b = env.req("POST", "/releases", env.feed, "r1", `{"package":"libz","version":"1.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/releases", env.feed, "r2", `{"package":"libz","version":"2.0.0","day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/advisories", env.feed, "a1",
		`{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":80,"likelihood":0,"day":0}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/deployments/d1/scans", env.scanner, "s1",
		`{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	env.mustStatus(resp, b, http.StatusOK)

	// Team t1 freezes own d1 for [3, 7] on day 1; ops adds overlapping freeze [7, 10] on day 1
	resp, b = env.req("POST", "/freezes", env.t1, "f-t1", `{"deployment_id":"d1","from":3,"until":7,"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/freezes", env.ops, "f-ops", `{"deployment_id":"d1","from":7,"until":10,"day":1}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// On day 3 (in windows [0,3], frozen [3,7]) -> no upgrade!
	resp, b = env.req("POST", "/plans", env.ops, "p3", `{"day":3,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"upgrades":[]`) {
		t.Fatalf("expected no upgrades while frozen on day 3, got %s", string(b))
	}
	// On day 10 (in windows [0,3], frozen [7,10]) -> no upgrade!
	resp, b = env.req("POST", "/plans", env.ops, "p10", `{"day":10,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"upgrades":[]`) {
		t.Fatalf("expected no upgrades while frozen on day 10, got %s", string(b))
	}
	// On day 14 (14 % 7 == 0, unfrozen!) -> upgrade IS included!
	resp, b = env.req("POST", "/plans", env.ops, "p14", `{"day":14,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"deployment_id":"d1"`) || !strings.Contains(string(b), `"version":"2.0.0"`) {
		t.Fatalf("expected upgrade once unfrozen on day 14, got %s", string(b))
	}

	// Arbitrary-precision freeze beyond int64!
	hugeFrom := "99999999999999999999999999999999995" // mod 7 == 0
	resp, b = env.req("POST", "/freezes", env.t1, "f-huge",
		`{"deployment_id":"d1","from":`+hugeFrom+`,"until":`+hugeFrom+`,"day":`+hugeFrom+`}`)
	env.mustStatus(resp, b, http.StatusCreated)
	resp, b = env.req("POST", "/plans", env.ops, "p-huge-frozen", `{"day":`+hugeFrom+`,"slots":1}`)
	env.mustStatus(resp, b, http.StatusCreated)
	if !strings.Contains(string(b), `"upgrades":[]`) {
		t.Fatalf("expected huge-day freeze to block plan, got %s", string(b))
	}
}

func TestStage1UpgradeImportAndReExport(t *testing.T) {
	// Genuine Stage 1 export document (schema exposure-stage-1-v1, NO ecosystem fields anywhere!)
	s1RelResp := `{"release":{"package":"libz","version":"1.0.0","day":1}}`
	s1Rel2Resp := `{"release":{"package":"libz","version":"1.2.0","day":1}}`
	s1AdvResp := `{"advisory":{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":80,"likelihood":200,"published_day":2,"exploited_day":null}}`
	s1ScanResp := `{"deployment":{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3],"packages":[{"package":"libz","version":"1.0.0"}],"last_scan_day":3}}`
	s1StaleResp := `{"error":{"code":"stale_time","message":"day is older than highest accepted day"}}`
	s1PlanResp := `{"plan":{"day":3,"slots":1,"upgrades":[{"deployment_id":"d1","package":"libz","version":"1.2.0"}]}}`

	s1Doc := `{
		"schema": "exposure-stage-1-v1",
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
				"release_published": {"package": "libz", "version": "1.0.0", "day": 1},
				"idempotency": {
					"caller_id": "feed", "key": "s1-r1", "path": "/releases",
					"canonical_body": "{\"day\":1,\"package\":\"libz\",\"version\":\"1.0.0\"}",
					"status": 201, "response_json": ` + s1RelResp + `
				}
			},
			{
				"type": "release_published",
				"release_published": {"package": "libz", "version": "1.2.0", "day": 1},
				"idempotency": {
					"caller_id": "feed", "key": "s1-r2", "path": "/releases",
					"canonical_body": "{\"day\":1,\"package\":\"libz\",\"version\":\"1.2.0\"}",
					"status": 201, "response_json": ` + s1Rel2Resp + `
				}
			},
			{
				"type": "advisory_published",
				"advisory_published": {
					"advisory_id": "A1", "package": "libz",
					"ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
					"severity": 80, "likelihood": 200, "day": 2
				},
				"idempotency": {
					"caller_id": "feed", "key": "s1-a1", "path": "/advisories",
					"canonical_body": "{\"advisory_id\":\"A1\",\"day\":2,\"likelihood\":200,\"package\":\"libz\",\"ranges\":[{\"fixed\":\"1.2.0\",\"introduced\":\"1.0.0\"}],\"severity\":80}",
					"status": 201, "response_json": ` + s1AdvResp + `
				}
			},
			{
				"type": "scan_reported",
				"scan_reported": {
					"deployment_id": "d1", "day": 3,
					"packages": [{"package": "libz", "version": "1.0.0"}]
				},
				"idempotency": {
					"caller_id": "scanner", "key": "s1-sc1", "path": "/deployments/d1/scans",
					"canonical_body": "{\"day\":3,\"packages\":[{\"package\":\"libz\",\"version\":\"1.0.0\"}]}",
					"status": 200, "response_json": ` + s1ScanResp + `
				}
			},
			{
				"type": "idempotency_recorded",
				"idempotency": {
					"caller_id": "feed", "key": "s1-stale", "path": "/releases",
					"canonical_body": "{\"day\":1,\"package\":\"libz\",\"version\":\"9.0.0\"}",
					"status": 409, "response_json": ` + s1StaleResp + `
				}
			},
			{
				"type": "plan_created",
				"plan_created": {
					"day": 3, "slots": 1,
					"upgrades": [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]
				},
				"idempotency": {
					"caller_id": "ops", "key": "s1-p3", "path": "/plans",
					"canonical_body": "{\"day\":3,\"slots\":1}",
					"status": 201, "response_json": ` + s1PlanResp + `
				}
			}
		]
	}`

	env := newTestEnv(t)
	env.defaultReset()

	// Corrupted Stage 1 export (tampered refusal message) -> 422 leaving state unchanged
	corruptS1 := strings.Replace(s1Doc, "day is older than highest accepted day", "tampered", 1)
	resp, b := env.req("POST", "/_test/import", "", "", corruptS1)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")
	// Stage 1 doc with unexpected "ecosystem" -> 422
	corruptS1Eco := strings.Replace(s1Doc, `"package": "libz", "version": "1.0.0"`, `"ecosystem": "plain", "package": "libz", "version": "1.0.0"`, 1)
	resp, b = env.req("POST", "/_test/import", "", "", corruptS1Eco)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// Import valid Stage 1 export -> 204!
	resp, b = env.req("POST", "/_test/import", "", "", s1Doc)
	env.mustStatus(resp, b, http.StatusNoContent)

	// 1. Live Stage 2 reads show "ecosystem":"plain"
	resp, b = env.req("GET", "/deployments/d1", "ot", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"ecosystem":"plain"`) {
		t.Fatalf("expected ecosystem:plain on upgraded deployment read, got %s", string(b))
	}
	resp, b = env.req("GET", "/exposures", "ot", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"ecosystem":"plain"`) || !strings.Contains(string(b), `"fix_by":33`) {
		t.Fatalf("expected ecosystem:plain and fix_by:33 on upgraded exposure, got %s", string(b))
	}
	resp, b = env.req("GET", "/advisories/A1", "ot", "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"ecosystem":"plain"`) {
		t.Fatalf("expected ecosystem:plain on upgraded advisory, got %s", string(b))
	}

	// 2. Pre-export Stage 1 idempotency keys replay EXACT original Stage 1 bytes (NO ecosystem field!)
	checkStage1Replays := func(target *testEnv, label string) {
		t.Helper()
		r, body := target.req("POST", "/releases", "ft", "s1-r1", `{"package":"libz","version":"1.0.0","day":1}`)
		target.mustStatus(r, body, http.StatusCreated)
		if string(body) != s1RelResp {
			t.Fatalf("%s: s1-r1 replay mismatch:\ngot:  %s\nwant: %s", label, string(body), s1RelResp)
		}
		r, body = target.req("POST", "/deployments/d1/scans", "st", "s1-sc1", `{"day":3,"packages":[{"package":"libz","version":"1.0.0"}]}`)
		target.mustStatus(r, body, http.StatusOK)
		if string(body) != s1ScanResp {
			t.Fatalf("%s: s1-sc1 replay mismatch:\ngot:  %s\nwant: %s", label, string(body), s1ScanResp)
		}
		r, body = target.req("POST", "/plans", "ot", "s1-p3", `{"day":3,"slots":1}`)
		target.mustStatus(r, body, http.StatusCreated)
		if string(body) != s1PlanResp {
			t.Fatalf("%s: s1-p3 replay mismatch:\ngot:  %s\nwant: %s", label, string(body), s1PlanResp)
		}
		r, body = target.req("POST", "/releases", "ft", "s1-stale", `{"package":"libz","version":"9.0.0","day":1}`)
		target.mustErrorCode(r, body, http.StatusConflict, "stale_time")
		if string(body) != s1StaleResp {
			t.Fatalf("%s: s1-stale replay mismatch:\ngot:  %s\nwant: %s", label, string(body), s1StaleResp)
		}
	}
	checkStage1Replays(env, "immediately after s1 import")

	// 3. Continue quarter in Stage 2: publish heron release, yank it, freeze d1, create a Stage 2 refusal
	resp, s2RelResp := env.req("POST", "/releases", "ft", "s2-h1", `{"ecosystem":"heron","package":"foo","version":"1.0","day":4}`)
	env.mustStatus(resp, s2RelResp, http.StatusCreated)
	resp, s2YankResp := env.req("POST", "/yanks", "ft", "s2-y1", `{"ecosystem":"heron","package":"foo","version":"1.0.0","day":5}`)
	env.mustStatus(resp, s2YankResp, http.StatusOK)
	resp, s2FrzResp := env.req("POST", "/freezes", "tt1", "s2-f1", `{"deployment_id":"d1","from":6,"until":7,"day":5}`)
	env.mustStatus(resp, s2FrzResp, http.StatusCreated)

	// 4. Restart Stage 2 -> Stage 1 pre-export replays + Stage 2 replays all preserved verbatim!
	env.restart()
	checkStage1Replays(env, "after s2 restart")
	resp, b = env.req("POST", "/yanks", "ft", "s2-y1", `{"ecosystem":"heron","package":"foo","version":"1.0.0","day":5}`)
	env.mustStatus(resp, b, http.StatusOK)
	if !bytes.Equal(b, s2YankResp) {
		t.Fatalf("s2-y1 replay mismatch after restart")
	}

	// 5. Re-export from Stage 2 and re-import into a brand-new Stage 2 server!
	resp, s2Export := env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(resp, s2Export, http.StatusOK)
	if !strings.Contains(string(s2Export), `"schema":"exposure-stage-3-v1"`) {
		t.Fatalf("expected exposure-stage-3-v1 schema, got %s", string(s2Export))
	}

	env2 := newTestEnv(t)
	// Tampering with Stage 2 export must return 422!
	tamperedS2 := strings.Replace(string(s2Export), `"version":"1.0"`, `"version":"1.0.0"`, 1)
	resp, b = env2.req("POST", "/_test/import", "", "", tamperedS2)
	env2.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// Valid Stage 2 export imports cleanly and preserves BOTH Stage 1 and Stage 2 replays verbatim!
	resp, b = env2.req("POST", "/_test/import", "", "", string(s2Export))
	env2.mustStatus(resp, b, http.StatusNoContent)
	checkStage1Replays(env2, "after s2 re-export/re-import")
	resp, b = env2.req("POST", "/releases", "ft", "s2-h1", `{"ecosystem":"heron","package":"foo","version":"1.0","day":4}`)
	env2.mustStatus(resp, b, http.StatusCreated)
	if !bytes.Equal(b, s2RelResp) {
		t.Fatalf("s2-h1 replay mismatch after re-import")
	}
	resp, b = env2.req("POST", "/freezes", "tt1", "s2-f1", `{"deployment_id":"d1","from":6,"until":7,"day":5}`)
	env2.mustStatus(resp, b, http.StatusCreated)
	if !bytes.Equal(b, s2FrzResp) {
		t.Fatalf("s2-f1 replay mismatch after re-import")
	}
}

func TestStage1CorruptedPlanRejected(t *testing.T) {
	// Exact repro from review-3-d1f502d.md:
	// Accepted Stage 1 (0198065) chooses 3.0.0 over 2.0.0 when both cleanly fix A.
	// Changing BOTH plan_created.upgrades[0].version and idempotency.response_json.plan.upgrades[0].version
	// from "3.0.0" to "2.0.0" must be rejected with 422 leaving destination state untouched.
	validPlanResp := `{"plan":{"day":0,"slots":1,"upgrades":[{"deployment_id":"d","package":"a","version":"3.0.0"}]}}`
	validS1Doc := `{
		"schema": "exposure-stage-1-v1",
		"events": [
			{
				"type": "reset",
				"reset": {
					"teams": [{"team_id": "t", "token": "tt"}],
					"deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 3, "windows": [0]}],
					"feed_token": "f", "scanner_token": "s", "ops_token": "o"
				}
			},
			{
				"type": "release_published",
				"release_published": {"package": "a", "version": "1.0.0", "day": 0},
				"idempotency": {
					"caller_id": "feed", "key": "r1", "path": "/releases",
					"canonical_body": "{\"day\":0,\"package\":\"a\",\"version\":\"1.0.0\"}",
					"status": 201, "response_json": {"release":{"package":"a","version":"1.0.0","day":0}}
				}
			},
			{
				"type": "release_published",
				"release_published": {"package": "a", "version": "2.0.0", "day": 0},
				"idempotency": {
					"caller_id": "feed", "key": "r2", "path": "/releases",
					"canonical_body": "{\"day\":0,\"package\":\"a\",\"version\":\"2.0.0\"}",
					"status": 201, "response_json": {"release":{"package":"a","version":"2.0.0","day":0}}
				}
			},
			{
				"type": "release_published",
				"release_published": {"package": "a", "version": "3.0.0", "day": 0},
				"idempotency": {
					"caller_id": "feed", "key": "r3", "path": "/releases",
					"canonical_body": "{\"day\":0,\"package\":\"a\",\"version\":\"3.0.0\"}",
					"status": 201, "response_json": {"release":{"package":"a","version":"3.0.0","day":0}}
				}
			},
			{
				"type": "scan_reported",
				"scan_reported": {"deployment_id": "d", "day": 0, "packages": [{"package": "a", "version": "1.0.0"}]},
				"idempotency": {
					"caller_id": "scanner", "key": "sc1", "path": "/deployments/d/scans",
					"canonical_body": "{\"day\":0,\"packages\":[{\"package\":\"a\",\"version\":\"1.0.0\"}]}",
					"status": 200, "response_json": {"deployment":{"deployment_id":"d","team_id":"t","criticality":3,"windows":[0],"packages":[{"package":"a","version":"1.0.0"}],"last_scan_day":0}}
				}
			},
			{
				"type": "advisory_published",
				"advisory_published": {
					"advisory_id": "A", "package": "a",
					"ranges": [{"introduced": null, "fixed": "2.0.0"}],
					"severity": 90, "likelihood": 0, "day": 0
				},
				"idempotency": {
					"caller_id": "feed", "key": "adv1", "path": "/advisories",
					"canonical_body": "{\"advisory_id\":\"A\",\"day\":0,\"likelihood\":0,\"package\":\"a\",\"ranges\":[{\"fixed\":\"2.0.0\",\"introduced\":null}],\"severity\":90}",
					"status": 201, "response_json": {"advisory":{"advisory_id":"A","package":"a","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":90,"likelihood":0,"published_day":0,"exploited_day":null}}
				}
			},
			{
				"type": "plan_created",
				"plan_created": {"day": 0, "slots": 1, "upgrades": [{"deployment_id": "d", "package": "a", "version": "3.0.0"}]},
				"idempotency": {
					"caller_id": "ops", "key": "plan", "path": "/plans",
					"canonical_body": "{\"day\":0,\"slots\":1}",
					"status": 201, "response_json": ` + validPlanResp + `
				}
			}
		]
	}`

	env := newTestEnv(t)
	env.defaultReset()
	resp, b := env.req("POST", "/releases", env.feed, "pre-rel", `{"package":"keep","version":"1.0.0","day":5}`)
	env.mustStatus(resp, b, http.StatusCreated)

	// Alter BOTH plan_created.upgrades[0].version and response_json.plan.upgrades[0].version from 3.0.0 -> 2.0.0
	corruptPlanDoc := strings.Replace(validS1Doc,
		`"upgrades": [{"deployment_id": "d", "package": "a", "version": "3.0.0"}]`,
		`"upgrades": [{"deployment_id": "d", "package": "a", "version": "2.0.0"}]`, 1)
	corruptPlanDoc = strings.Replace(corruptPlanDoc,
		`"upgrades":[{"deployment_id":"d","package":"a","version":"3.0.0"}]`,
		`"upgrades":[{"deployment_id":"d","package":"a","version":"2.0.0"}]`, 1)

	resp, b = env.req("POST", "/_test/import", "", "", corruptPlanDoc)
	env.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// Destination state must remain completely untouched (day still 5 with original ops token!)
	resp, b = env.req("GET", "/summary", env.ops, "", "")
	env.mustStatus(resp, b, http.StatusOK)
	if !strings.Contains(string(b), `"day":5`) {
		t.Fatalf("destination state changed after rejected stage-1 plan import: %s", string(b))
	}

	// Valid unmodified Stage 1 export imports cleanly and preserves exact 3.0.0 retry across restart & Stage 2 re-export/re-import!
	resp, b = env.req("POST", "/_test/import", "", "", validS1Doc)
	env.mustStatus(resp, b, http.StatusNoContent)

	resp, retryBody := env.req("POST", "/plans", "o", "plan", `{"day":0,"slots":1}`)
	env.mustStatus(resp, retryBody, http.StatusCreated)
	if string(retryBody) != validPlanResp {
		t.Fatalf("stage-1 plan retry mismatch:\ngot:  %s\nwant: %s", string(retryBody), validPlanResp)
	}

	env.restart()
	resp, retryBody = env.req("POST", "/plans", "o", "plan", `{"day":0,"slots":1}`)
	env.mustStatus(resp, retryBody, http.StatusCreated)
	if string(retryBody) != validPlanResp {
		t.Fatalf("stage-1 plan retry mismatch after restart:\ngot:  %s\nwant: %s", string(retryBody), validPlanResp)
	}

	resp, s2Export := env.req("GET", "/_test/export", "", "", "")
	env.mustStatus(resp, s2Export, http.StatusOK)

	// Tampering with the origin_stage=1 plan inside a Stage 2 re-export must ALSO be rejected with 422!
	var doc ExportDocument
	if err := json.Unmarshal(s2Export, &doc); err != nil {
		t.Fatalf("unmarshal s2 export: %v", err)
	}
	doc.Events[len(doc.Events)-1].PlanCreated.Upgrades[0].Version = "2.0.0"
	doc.Events[len(doc.Events)-1].Idempotency.ResponseJSON = json.RawMessage(`{"plan":{"day":0,"slots":1,"upgrades":[{"deployment_id":"d","package":"a","version":"2.0.0"}]}}`)
	tamperedS2, _ := json.Marshal(doc)

	env2 := newTestEnv(t)
	resp, b = env2.req("POST", "/_test/import", "", "", string(tamperedS2))
	env2.mustErrorCode(resp, b, http.StatusUnprocessableEntity, "validation_failed")

	// Unmodified Stage 2 re-export imports cleanly and preserves exact Stage 1 plan retry bytes!
	resp, b = env2.req("POST", "/_test/import", "", "", string(s2Export))
	env2.mustStatus(resp, b, http.StatusNoContent)
	resp, retryBody = env2.req("POST", "/plans", "o", "plan", `{"day":0,"slots":1}`)
	env2.mustStatus(resp, retryBody, http.StatusCreated)
	if string(retryBody) != validPlanResp {
		t.Fatalf("stage-1 plan retry mismatch after s2 re-export/re-import:\ngot:  %s\nwant: %s", string(retryBody), validPlanResp)
	}
}
