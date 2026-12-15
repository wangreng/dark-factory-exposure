package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	maxNormalBodyBytes = 8 << 20  // 8 MiB
	maxImportBodyBytes = 64 << 20 // 64 MiB
)

type Server struct {
	store *Store
}

func NewServer(store *Store) *Server {
	return &Server{store: store}
}

func writeJSON(w http.ResponseWriter, status int, payload []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, makeErrorJSON(code, message))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ep := r.URL.EscapedPath()
	if ep == "" || ep[0] != '/' {
		writeError(w, http.StatusNotFound, "not_found", "unknown route")
		return
	}
	rawSegs := strings.Split(ep[1:], "/")
	segs := make([]string, len(rawSegs))
	for i, seg := range rawSegs {
		u, err := url.PathUnescape(seg)
		if err != nil {
			writeError(w, http.StatusNotFound, "not_found", "invalid path encoding")
			return
		}
		segs[i] = u
	}

	switch len(segs) {
	case 1:
		switch segs[0] {
		case "health":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			writeJSON(w, http.StatusOK, []byte(`{"status":"ok"}`))
			return
		case "dashboard":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handleGetDashboard(w, r)
			return
		case "tokens":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostTokens(w, r)
			return
		case "releases":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostReleases(w, r)
			return
		case "yanks":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostYanks(w, r)
			return
		case "freezes":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostFreezes(w, r)
			return
		case "acceptances":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostAcceptances(w, r)
			return
		case "advisories":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostAdvisories(w, r)
			return
		case "exposures":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handleGetExposures(w, r)
			return
		case "plans":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostPlans(w, r)
			return
		case "summary":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handleGetSummary(w, r)
			return
		}

	case 2:
		switch segs[0] {
		case "_test":
			switch segs[1] {
			case "reset":
				if r.Method != http.MethodPost {
					writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
					return
				}
				s.handleTestReset(w, r)
				return
			case "export":
				if r.Method != http.MethodGet {
					writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
					return
				}
				s.handleTestExport(w, r)
				return
			case "import":
				if r.Method != http.MethodPost {
					writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
					return
				}
				s.handleTestImport(w, r)
				return
			}
		case "advisories":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handleGetAdvisory(w, r, segs[1])
			return
		case "deployments":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handleGetDeployment(w, r, segs[1])
			return
		}

	case 3:
		switch {
		case segs[0] == "advisories" && segs[2] == "exploited":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostAdvisoryExploited(w, r, segs[1])
			return
		case segs[0] == "advisories" && segs[2] == "amendments":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostAdvisoryAmendments(w, r, segs[1])
			return
		case segs[0] == "advisories" && segs[2] == "withdrawal":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostAdvisoryWithdrawal(w, r, segs[1])
			return
		case segs[0] == "deployments" && segs[2] == "scans":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostDeploymentScans(w, r, segs[1])
			return
		case segs[0] == "deployments" && segs[2] == "changes":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			s.handlePostDeploymentChanges(w, r, segs[1])
			return
		}
	}

	writeError(w, http.StatusNotFound, "not_found", "unknown route")
}

func readBodyLimited(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, io.EOF
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, io.ErrUnexpectedEOF
	}
	return data, nil
}

func (s *Server) authenticateLocked(r *http.Request) (Caller, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return Caller{}, false
	}
	h := vals[0]
	const prefix = "Bearer "
	if !strings.HasPrefix(h, prefix) {
		return Caller{}, false
	}
	tok := h[len(prefix):]
	if tok == "" {
		return Caller{}, false
	}
	caller, ok := s.store.state.ActiveTokens[tok]
	return caller, ok
}

func (s *Server) checkIdempotencyLocked(w http.ResponseWriter, caller Caller, key, path, canonicalBody string) bool {
	rec, exists := s.store.state.Idempotency[IdempotencyKey{CallerID: caller.ID(), Key: key}]
	if !exists {
		return false
	}
	if rec.Path == path && rec.CanonicalBody == canonicalBody {
		writeJSON(w, rec.Status, rec.ResponseJSON)
		return true
	}
	writeError(w, http.StatusConflict, "idempotency_key_reuse", "idempotency key reused with different request")
	return true
}

func (s *Server) recordRefusalLocked(w http.ResponseWriter, caller Caller, key, path, canonicalBody string, status int, code, msg string) {
	resp := makeErrorJSON(code, msg)
	rec := &IdempotencyRecord{
		CallerID:      caller.ID(),
		Key:           key,
		Path:          path,
		CanonicalBody: canonicalBody,
		Status:        status,
		ResponseJSON:  resp,
	}
	ev := Event{
		Type:        "idempotency_recorded",
		Idempotency: rec,
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, status, resp)
}

// --- Test endpoints ---

func (s *Server) handleTestReset(w http.ResponseWriter, r *http.Request) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	v, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	rd, err := parseResetData(v)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	ev := Event{Type: "reset", Reset: &rd}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist reset")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	s.store.clearPrefixCacheLocked()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestExport(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	events := make([]Event, len(s.store.state.EpochEvents))
	copy(events, s.store.state.EpochEvents)
	minAsOf := s.store.state.MinAsOfDay.Clone()
	minKnown := s.store.state.MinKnownDay.Clone()
	s.store.mu.RUnlock()

	doc := ExportDocument{
		Schema:      ExportSchemaStage4,
		MinAsOfDay:  minAsOf,
		MinKnownDay: minKnown,
		Events:      events,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to marshal export")
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleTestImport(w http.ResponseWriter, r *http.Request) {
	raw, readErr := readBodyLimited(r, maxImportBodyBytes)
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	v, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	events, newState, err := parseAndValidateImport(v)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	ev := Event{
		Type:        "import",
		MinAsOfDay:  newState.MinAsOfDay.Ptr(),
		MinKnownDay: newState.MinKnownDay.Ptr(),
		Import:      events,
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist import")
		return
	}
	s.store.state = newState
	s.store.clearPrefixCacheLocked()
	w.WriteHeader(http.StatusNoContent)
}

// --- Mutating API endpoints ---

func (s *Server) handlePostTokens(w http.ResponseWriter, r *http.Request) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops role required")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseTokenRequest(jv)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	if req.TeamID != "" && !s.store.state.Teams[req.TeamID] {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusNotFound, "not_found", errMsgUnknownTeam)
		return
	}
	if s.store.state.SeenTokens[req.Token] {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "token_taken", errMsgTokenTaken)
		return
	}

	type tokenResp struct {
		Role   string `json:"role,omitempty"`
		TeamID string `json:"team_id,omitempty"`
		Day    Day    `json:"day"`
	}
	respBytes, _ := json.Marshal(struct {
		Token tokenResp `json:"token"`
	}{
		Token: tokenResp{
			Role:   req.Role,
			TeamID: req.TeamID,
			Day:    req.Day,
		},
	})

	ev := Event{
		Type: "token_rotated",
		TokenRotated: &TokenRotatedPayload{
			Role:   req.Role,
			TeamID: req.TeamID,
			Token:  req.Token,
			Day:    req.Day,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusOK,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusOK, respBytes)
}

func (s *Server) handlePostReleases(w http.ResponseWriter, r *http.Request) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed role required")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseReleaseRequest(jv, true, true)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	pk := PkgKey{Ecosystem: req.Ecosystem, Package: req.Package}
	if _, exists := s.store.state.Releases[pk][req.Version.Canonical]; exists {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "already_released", errMsgAlreadyReleased)
		return
	}

	payload := &ReleasePayload{
		Ecosystem: req.Ecosystem,
		Package:   req.Package,
		Version:   req.Version.Raw,
		Day:       req.Day,
		Requires:  req.Requires,
	}
	respBytes, _ := json.Marshal(struct {
		Release *ReleasePayload `json:"release"`
	}{Release: payload})

	ev := Event{
		Type:             "release_published",
		ReleasePublished: payload,
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusCreated,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusCreated, respBytes)
}

func (s *Server) handlePostYanks(w http.ResponseWriter, r *http.Request) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed role required")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseYankRequest(jv)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	pk := PkgKey{Ecosystem: req.Ecosystem, Package: req.Package}
	relRec, exists := s.store.state.Releases[pk][req.Version.Canonical]
	if !exists {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "unknown_release", errMsgUnknownRelease)
		return
	}
	if relRec.Yanked {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "already_yanked", errMsgAlreadyYanked)
		return
	}

	view := YankView{
		Ecosystem: req.Ecosystem,
		Package:   req.Package,
		Version:   relRec.Raw,
		Day:       req.Day,
	}
	respBytes, _ := json.Marshal(struct {
		Yank YankView `json:"yank"`
	}{Yank: view})

	ev := Event{
		Type: "release_yanked",
		ReleaseYanked: &YankPayload{
			Ecosystem: req.Ecosystem,
			Package:   req.Package,
			Version:   relRec.Raw,
			Day:       req.Day,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusOK,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusOK, respBytes)
}

func (s *Server) handlePostFreezes(w http.ResponseWriter, r *http.Request) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "ops" && caller.Role != "team" {
		writeError(w, http.StatusForbidden, "forbidden", "ops or team role required")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseFreezeRequest(jv)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	dep, exists := s.store.state.Deployments[req.DeploymentID]
	if !exists || (caller.Role == "team" && dep.TeamID != caller.TeamID) {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusNotFound, "not_found", errMsgUnknownDeploy)
		return
	}

	fr := Freeze{
		DeploymentID: req.DeploymentID,
		From:         req.From,
		Until:        req.Until,
		Day:          req.Day,
	}
	respBytes, _ := json.Marshal(struct {
		Freeze Freeze `json:"freeze"`
	}{Freeze: fr})

	ev := Event{
		Type: "freeze_created",
		FreezeCreated: &FreezePayload{
			DeploymentID: req.DeploymentID,
			From:         req.From,
			Until:        req.Until,
			Day:          req.Day,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusCreated,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusCreated, respBytes)
}

func (s *Server) handlePostAdvisories(w http.ResponseWriter, r *http.Request) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed role required")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseAdvisoryRequest(jv, true)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	if _, exists := s.store.state.Advisories[req.AdvisoryID]; exists {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "already_exists", errMsgAlreadyExists)
		return
	}

	view := AdvisoryView{
		AdvisoryID:   req.AdvisoryID,
		Ecosystem:    req.Ecosystem,
		Package:      req.Package,
		Ranges:       req.Ranges,
		Severity:     req.Severity,
		Likelihood:   req.Likelihood,
		PublishedDay: req.Day,
		ExploitedDay: nil,
	}
	respBytes, _ := json.Marshal(struct {
		Advisory AdvisoryView `json:"advisory"`
	}{Advisory: view})

	ev := Event{
		Type: "advisory_published",
		AdvisoryPublished: &AdvisoryPayload{
			AdvisoryID: req.AdvisoryID,
			Ecosystem:  req.Ecosystem,
			Package:    req.Package,
			Ranges:     req.Ranges,
			Severity:   req.Severity,
			Likelihood: req.Likelihood,
			Day:        req.Day,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusCreated,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusCreated, respBytes)
}

func (s *Server) handlePostAdvisoryExploited(w http.ResponseWriter, r *http.Request, advisoryID string) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed role required")
		return
	}
	adv, exists := s.store.state.Advisories[advisoryID]
	if !exists {
		writeError(w, http.StatusNotFound, "not_found", "unknown advisory_id")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseExploitedRequest(jv, true)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	if adv.WithdrawnDay != nil {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "withdrawn", errMsgWithdrawn)
		return
	}
	if adv.ExploitedDay != nil {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "already_exploited", errMsgAlreadyExploited)
		return
	}
	if req.Since != nil && req.Since.Cmp(adv.PublishedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "before_publication", errMsgBeforePub)
		return
	}

	effDay := req.Day
	if req.Since != nil {
		effDay = *req.Since
	}
	view := s.store.state.advisoryView(adv)
	view.ExploitedDay = effDay.Ptr()
	respBytes, _ := json.Marshal(struct {
		Advisory AdvisoryView `json:"advisory"`
	}{Advisory: view})

	ev := Event{
		Type: "advisory_exploited",
		AdvisoryExploited: &AdvisoryExploitedPayload{
			AdvisoryID: advisoryID,
			Day:        req.Day,
			Since:      req.Since,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusOK,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusOK, respBytes)
}

func (s *Server) handlePostAdvisoryAmendments(w http.ResponseWriter, r *http.Request, advisoryID string) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed role required")
		return
	}
	adv, exists := s.store.state.Advisories[advisoryID]
	if !exists {
		writeError(w, http.StatusNotFound, "not_found", "unknown advisory_id")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseAmendmentRequest(jv, adv.Ecosystem)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	if adv.WithdrawnDay != nil {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "withdrawn", errMsgWithdrawn)
		return
	}

	view := s.store.state.advisoryView(adv)
	if len(req.Ranges) > 0 {
		rngs := make([]Range, len(req.Ranges))
		for i, rr := range req.Ranges {
			rngs[i] = rr.Clone()
		}
		view.Ranges = rngs
	}
	if req.Severity != nil {
		view.Severity = *req.Severity
	}
	view.AmendedDay = req.Day.Ptr()
	respBytes, _ := json.Marshal(struct {
		Advisory AdvisoryView `json:"advisory"`
	}{Advisory: view})

	ev := Event{
		Type: "advisory_amended",
		AdvisoryAmended: &AdvisoryAmendedPayload{
			AdvisoryID: advisoryID,
			Day:        req.Day,
			Ranges:     req.Ranges,
			Severity:   req.Severity,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusOK,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusOK, respBytes)
}

func (s *Server) handlePostAdvisoryWithdrawal(w http.ResponseWriter, r *http.Request, advisoryID string) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "feed" {
		writeError(w, http.StatusForbidden, "forbidden", "feed role required")
		return
	}
	adv, exists := s.store.state.Advisories[advisoryID]
	if !exists {
		writeError(w, http.StatusNotFound, "not_found", "unknown advisory_id")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseWithdrawalRequest(jv)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	if adv.WithdrawnDay != nil {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "withdrawn", errMsgWithdrawn)
		return
	}

	view := s.store.state.advisoryView(adv)
	view.WithdrawnDay = req.Day.Ptr()
	respBytes, _ := json.Marshal(struct {
		Advisory AdvisoryView `json:"advisory"`
	}{Advisory: view})

	ev := Event{
		Type: "advisory_withdrawn",
		AdvisoryWithdrawn: &AdvisoryWithdrawnPayload{
			AdvisoryID: advisoryID,
			Day:        req.Day,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusOK,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusOK, respBytes)
}

func (s *Server) handlePostAcceptances(w http.ResponseWriter, r *http.Request) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "ops" && caller.Role != "team" {
		writeError(w, http.StatusForbidden, "forbidden", "ops or team role required")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseAcceptanceRequest(jv)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	dep, exists := s.store.state.Deployments[req.DeploymentID]
	if !exists || (caller.Role == "team" && dep.TeamID != caller.TeamID) {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusNotFound, "not_found", errMsgUnknownDeploy)
		return
	}
	if _, exposed := s.store.state.Exposures[ExposureKey{DeploymentID: req.DeploymentID, AdvisoryID: req.AdvisoryID}]; !exposed {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "not_exposed", errMsgNotExposed)
		return
	}

	acc := Acceptance{
		DeploymentID: req.DeploymentID,
		AdvisoryID:   req.AdvisoryID,
		From:         req.Day,
		Until:        req.Until,
	}
	respBytes, _ := json.Marshal(struct {
		Acceptance Acceptance `json:"acceptance"`
	}{Acceptance: acc})

	ev := Event{
		Type: "acceptance_created",
		AcceptanceCreated: &AcceptancePayload{
			DeploymentID: req.DeploymentID,
			AdvisoryID:   req.AdvisoryID,
			From:         req.Day,
			Until:        req.Until,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusCreated,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusCreated, respBytes)
}

func (s *Server) handlePostDeploymentScans(w http.ResponseWriter, r *http.Request, deploymentID string) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "scanner" {
		writeError(w, http.StatusForbidden, "forbidden", "scanner role required")
		return
	}
	dep, exists := s.store.state.Deployments[deploymentID]
	if !exists {
		writeError(w, http.StatusNotFound, "not_found", "unknown deployment_id")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseScanRequest(jv, true)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.AddInt64(14).Cmp(s.store.state.HighestAcceptedDay) < 0 || req.Day.Cmp(s.store.state.MinKnownDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	installed := make([]InstalledPackage, 0, len(req.Packages))
	for _, sp := range req.Packages {
		pk := PkgKey{Ecosystem: sp.Ecosystem, Package: sp.Package}
		if _, released := s.store.state.Releases[pk][sp.Version.Canonical]; !released {
			s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "unknown_release", errMsgUnknownRelease)
			return
		}
		installed = append(installed, InstalledPackage{
			Ecosystem: sp.Ecosystem,
			Package:   sp.Package,
			Version:   sp.Version.Raw,
		})
	}
	sort.Slice(installed, func(i, j int) bool {
		if installed[i].Ecosystem != installed[j].Ecosystem {
			return installed[i].Ecosystem < installed[j].Ecosystem
		}
		return installed[i].Package < installed[j].Package
	})

	var depView DeploymentView
	if dep.LastScanDay != nil && req.Day.Cmp(*dep.LastScanDay) < 0 {
		// A later scan already exists on this deployment; current deployment state stays at that later scan.
		depView = s.store.state.deploymentView(dep)
	} else {
		win := make([]int, len(dep.Windows))
		copy(win, dep.Windows)
		depView = DeploymentView{
			DeploymentID: dep.DeploymentID,
			TeamID:       dep.TeamID,
			Criticality:  dep.Criticality,
			Windows:      win,
			Packages:     installed,
			LastScanDay:  req.Day.Ptr(),
		}
	}
	respBytes, _ := json.Marshal(struct {
		Deployment DeploymentView `json:"deployment"`
	}{Deployment: depView})

	ev := Event{
		Type: "scan_reported",
		ScanReported: &ScanPayload{
			DeploymentID: deploymentID,
			Day:          req.Day,
			Packages:     installed,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusOK,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusOK, respBytes)
}

func (s *Server) handlePostDeploymentChanges(w http.ResponseWriter, r *http.Request, deploymentID string) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops role required")
		return
	}
	dep, exists := s.store.state.Deployments[deploymentID]
	if !exists {
		writeError(w, http.StatusNotFound, "not_found", "unknown deployment_id")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parseChangeRequest(jv)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	depView := s.store.state.deploymentView(dep)
	if req.Criticality != nil {
		depView.Criticality = *req.Criticality
	}
	if req.Windows != nil {
		win := make([]int, len(req.Windows))
		copy(win, req.Windows)
		depView.Windows = win
	}
	respBytes, _ := json.Marshal(struct {
		Deployment DeploymentView `json:"deployment"`
	}{Deployment: depView})

	ev := Event{
		Type: "deployment_changed",
		DeploymentChanged: &DeploymentChangePayload{
			DeploymentID: deploymentID,
			Day:          req.Day,
			Criticality:  req.Criticality,
			Windows:      req.Windows,
		},
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusOK,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusOK, respBytes)
}

func (s *Server) handlePostPlans(w http.ResponseWriter, r *http.Request) {
	raw, readErr := readBodyLimited(r, maxNormalBodyBytes)

	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops role required")
		return
	}
	idemKey, err := validateIdempotencyHeader(r.Header.Values("Idempotency-Key"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if readErr != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid request body")
		return
	}
	jv, err := parseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	req, err := parsePlanRequest(jv)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	canon := jv.canonical()
	path := r.URL.Path

	if s.checkIdempotencyLocked(w, caller, idemKey, path, canon) {
		return
	}
	if req.Day.Cmp(s.store.state.HighestAcceptedDay) < 0 {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "stale_time", errMsgStaleTime)
		return
	}
	if _, exists := s.store.state.Plans[req.Day.String()]; exists {
		s.recordRefusalLocked(w, caller, idemKey, path, canon, http.StatusConflict, "already_planned", errMsgAlreadyPlanned)
		return
	}

	upgrades := s.store.state.computePlan(req.Day, req.Slots)
	plan := &Plan{
		Day:      req.Day,
		Slots:    req.Slots,
		Upgrades: upgrades,
	}
	respBytes, _ := json.Marshal(struct {
		Plan *Plan `json:"plan"`
	}{Plan: plan})

	ev := Event{
		Type:        "plan_created",
		PlanCreated: plan,
		Idempotency: &IdempotencyRecord{
			CallerID:      caller.ID(),
			Key:           idemKey,
			Path:          path,
			CanonicalBody: canon,
			Status:        http.StatusCreated,
			ResponseJSON:  respBytes,
		},
	}
	if err := s.store.appendEventLocked(ev); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to persist event")
		return
	}
	_ = s.store.state.applyEvent(ev, false)
	writeJSON(w, http.StatusCreated, respBytes)
}

// --- Read-only API endpoints ---

func (s *Server) handleGetAdvisory(w http.ResponseWriter, r *http.Request, advisoryID string) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops role required")
		return
	}
	adv, exists := s.store.state.Advisories[advisoryID]
	if !exists {
		writeError(w, http.StatusNotFound, "not_found", "unknown advisory_id")
		return
	}
	view := s.store.state.advisoryView(adv)
	b, _ := json.Marshal(struct {
		Advisory AdvisoryView `json:"advisory"`
	}{Advisory: view})
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) parseAsOfLocked(q url.Values) (Day, bool, string) {
	vals, has := q["as_of"]
	if !has {
		return s.store.state.HighestAcceptedDay.Clone(), false, ""
	}
	if len(vals) != 1 {
		return Day{}, false, "duplicate as_of parameter"
	}
	d, err := ParseDayString(vals[0])
	if err != nil {
		return Day{}, false, "invalid as_of day"
	}
	if d.Cmp(s.store.state.MinAsOfDay) < 0 || d.Cmp(s.store.state.HighestAcceptedDay) > 0 {
		return Day{}, false, "as_of out of valid day range"
	}
	return d, true, ""
}

func (s *Server) parseAsOfAndKnownLocked(q url.Values) (Day, Day, bool, string) {
	asOf, hasAsOf, errMsg := s.parseAsOfLocked(q)
	if errMsg != "" {
		return Day{}, Day{}, false, errMsg
	}
	knownVals, hasKnown := q["known"]
	if !hasKnown {
		return asOf, s.store.state.HighestAcceptedDay.Clone(), hasAsOf, ""
	}
	if !hasAsOf {
		return Day{}, Day{}, false, "known requires as_of"
	}
	if len(knownVals) != 1 {
		return Day{}, Day{}, false, "duplicate known parameter"
	}
	known, err := ParseDayString(knownVals[0])
	if err != nil {
		return Day{}, Day{}, false, "invalid known day"
	}
	if known.Cmp(asOf) < 0 || known.Cmp(s.store.state.HighestAcceptedDay) > 0 || known.Cmp(s.store.state.MinKnownDay) < 0 {
		return Day{}, Day{}, false, "known out of valid day range"
	}
	return asOf, known, true, ""
}

func (s *Server) handleGetDeployment(w http.ResponseWriter, r *http.Request, deploymentID string) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "ops" && caller.Role != "team" {
		writeError(w, http.StatusForbidden, "forbidden", "ops or team role required")
		return
	}
	dep, exists := s.store.state.Deployments[deploymentID]
	if !exists || (caller.Role == "team" && dep.TeamID != caller.TeamID) {
		writeError(w, http.StatusNotFound, "not_found", "unknown deployment_id")
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid query string")
		return
	}
	evalDay, hasAsOf, errMsg := s.parseAsOfLocked(q)
	if errMsg != "" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", errMsg)
		return
	}
	st := s.store.state
	if hasAsOf {
		st = s.store.stateAsOfLocked(evalDay)
	}
	view := st.deploymentView(st.Deployments[deploymentID])
	b, _ := json.Marshal(struct {
		Deployment DeploymentView `json:"deployment"`
	}{Deployment: view})
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleGetExposures(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "ops" && caller.Role != "team" {
		writeError(w, http.StatusForbidden, "forbidden", "ops or team role required")
		return
	}

	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid query string")
		return
	}

	var filterDepID string
	if depVals, hasDep := q["deployment_id"]; hasDep {
		if len(depVals) != 1 {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "duplicate deployment_id parameter")
			return
		}
		filterDepID = depVals[0]
		dep, exists := s.store.state.Deployments[filterDepID]
		if !exists || (caller.Role == "team" && dep.TeamID != caller.TeamID) {
			writeError(w, http.StatusNotFound, "not_found", "unknown deployment_id")
			return
		}
	}

	limit := 100
	if limVals, hasLim := q["limit"]; hasLim {
		if len(limVals) != 1 || !posIntReg.MatchString(limVals[0]) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "limit must be an integer from 1 to 500")
			return
		}
		n, err := strconv.Atoi(limVals[0])
		if err != nil || n < 1 || n > 500 {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "limit must be an integer from 1 to 500")
			return
		}
		limit = n
	}

	hasAfter := false
	var afterDep, afterAdv string
	if afterVals, ok := q["after"]; ok {
		if len(afterVals) != 1 {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid after parameter")
			return
		}
		parts := strings.Split(afterVals[0], "/")
		if len(parts) != 2 || !idRegex.MatchString(parts[0]) || !idRegex.MatchString(parts[1]) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "after must be <deployment_id>/<advisory_id>")
			return
		}
		hasAfter = true
		afterDep = parts[0]
		afterAdv = parts[1]
	}

	var filterEco string
	if ecoVals, hasEco := q["ecosystem"]; hasEco {
		if len(ecoVals) != 1 || !IsValidEcosystem(ecoVals[0]) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid ecosystem parameter")
			return
		}
		filterEco = ecoVals[0]
	}

	evalDay, knownDay, hasHist, errMsg := s.parseAsOfAndKnownLocked(q)
	if errMsg != "" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", errMsg)
		return
	}
	st := s.store.state
	if hasHist {
		st = s.store.stateAsOfKnownLocked(evalDay, knownDay)
	}

	matched := make([]*Exposure, 0)
	for _, exp := range st.Exposures {
		if filterDepID != "" && exp.DeploymentID != filterDepID {
			continue
		}
		if filterEco != "" && exp.Ecosystem != filterEco {
			continue
		}
		if caller.Role == "team" {
			dep := st.Deployments[exp.DeploymentID]
			if dep.TeamID != caller.TeamID {
				continue
			}
		}
		if hasAfter {
			if exp.DeploymentID < afterDep || (exp.DeploymentID == afterDep && exp.AdvisoryID <= afterAdv) {
				continue
			}
		}
		matched = append(matched, exp)
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].DeploymentID != matched[j].DeploymentID {
			return matched[i].DeploymentID < matched[j].DeploymentID
		}
		return matched[i].AdvisoryID < matched[j].AdvisoryID
	})

	hasMore := false
	if len(matched) > limit {
		hasMore = true
		matched = matched[:limit]
	}

	type depEcoKey struct {
		depID string
		eco   string
	}
	viaCache := make(map[depEcoKey]map[string][]string)

	views := make([]ExposureView, 0, len(matched))
	for _, exp := range matched {
		adv := st.Advisories[exp.AdvisoryID]
		dk := depEcoKey{depID: exp.DeploymentID, eco: exp.Ecosystem}
		viaMap, ok := viaCache[dk]
		if !ok {
			viaMap = st.computeViaForDepEco(st.Deployments[exp.DeploymentID], exp.Ecosystem)
			viaCache[dk] = viaMap
		}
		via := viaMap[exp.Package]
		if via == nil {
			via = make([]string, 0)
		}
		fixBy := st.exposureFixBy(exp)
		accUntil := st.acceptedUntilOnDay(exp.DeploymentID, exp.AdvisoryID, evalDay)
		views = append(views, ExposureView{
			DeploymentID:  exp.DeploymentID,
			AdvisoryID:    exp.AdvisoryID,
			Ecosystem:     exp.Ecosystem,
			Package:       exp.Package,
			Version:       exp.Version.Raw,
			Via:           via,
			OpenedDay:     exp.OpenedDay,
			FixBy:         fixBy,
			Exploited:     adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(evalDay) <= 0,
			Overdue:       accUntil == nil && evalDay.Cmp(fixBy) > 0,
			AcceptedUntil: accUntil,
		})
	}

	b, _ := json.Marshal(struct {
		Exposures []ExposureView `json:"exposures"`
		HasMore   bool           `json:"has_more"`
	}{
		Exposures: views,
		HasMore:   hasMore,
	})
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleGetSummary(w http.ResponseWriter, r *http.Request) {
	s.store.mu.RLock()
	defer s.store.mu.RUnlock()

	caller, ok := s.authenticateLocked(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or invalid token")
		return
	}
	if caller.Role != "ops" {
		writeError(w, http.StatusForbidden, "forbidden", "ops role required")
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid query string")
		return
	}
	evalDay, knownDay, hasHist, errMsg := s.parseAsOfAndKnownLocked(q)
	if errMsg != "" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", errMsg)
		return
	}
	st := s.store.state
	if hasHist {
		st = s.store.stateAsOfKnownLocked(evalDay, knownDay)
	}
	summary := st.computeSummaryOnDay(evalDay)
	b, _ := json.Marshal(summary)
	writeJSON(w, http.StatusOK, b)
}
