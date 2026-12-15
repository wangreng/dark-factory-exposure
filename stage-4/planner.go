package main

import (
	"math/bits"
	"sort"
)

type verEval struct {
	relRec      *ReleaseRecord
	netScore    int64
	todayNetW   int64
	newlyOpened int
	closedCount int
}

func isBetterVersion(a, b verEval) bool {
	if a.netScore != b.netScore {
		return a.netScore > b.netScore
	}
	if a.newlyOpened != b.newlyOpened {
		return a.newlyOpened < b.newlyOpened
	}
	if a.closedCount != b.closedCount {
		return a.closedCount > b.closedCount
	}
	return a.relRec.Version.Compare(b.relRec.Version) > 0
}

// computePlan implements the Stage 3 dependency-aware coordinated shared-slot planner (§2.5)
// strictly satisfying Stage 1, Stage 2, and Stage 3 Rules 3 & 4.
func (s *State) computePlan(day Day, slots int) []Upgrade {
	if slots == 0 {
		return []Upgrade{}
	}
	dow := day.Mod7()

	// 1. Identify eligible deployments (in window today AND not frozen today) and freeze-aware delta (1..30).
	eligibleDep := make(map[string]bool, len(s.Deployments))
	deltaCache := make(map[string]int64, len(s.Deployments))
	openByDP := make(map[depPkgKey][]*Exposure)

	for _, exp := range s.Exposures {
		// Stage 4: Rule 4 and planning exclude open exposures accepted on plan.day.
		if s.acceptedUntilOnDay(exp.DeploymentID, exp.AdvisoryID, day) != nil {
			continue
		}
		ok, checked := eligibleDep[exp.DeploymentID]
		if !checked {
			dep := s.Deployments[exp.DeploymentID]
			if dep.IsFrozenOn(day) {
				eligibleDep[exp.DeploymentID] = false
				continue
			}
			var winSet [7]bool
			for _, w := range dep.Windows {
				winSet[w] = true
			}
			if !winSet[dow] {
				eligibleDep[exp.DeploymentID] = false
				continue
			}
			eligibleDep[exp.DeploymentID] = true
			ok = true

			delta := int64(30)
			for k := int64(1); k <= 30; k++ {
				if winSet[(dow+int(k))%7] && !dep.IsFrozenOn(day.AddInt64(k)) {
					delta = k
					break
				}
			}
			deltaCache[exp.DeploymentID] = delta
		}
		if !ok {
			continue
		}
		dp := depPkgKey{depID: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}
		openByDP[dp] = append(openByDP[dp], exp)
	}

	if len(openByDP) == 0 {
		return []Upgrade{}
	}

	// Exact multi-day projected scaled loss over t in [day, day+delta-1] (scale 1000),
	// accounting for per-day accepted risk (weight 0 on accepted days).
	projectedLoss := func(depID string, crit int, adv *Advisory, fixBy Day, delta int64) int64 {
		var expMult int64
		if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(day) <= 0 {
			expMult = 10000
		} else {
			expMult = int64(1000 + 3*adv.Likelihood)
		}
		base := int64(crit) * int64(adv.Severity) * expMult
		var total int64
		for k := int64(0); k < delta; k++ {
			t := day.AddInt64(k)
			if s.acceptedUntilOnDay(depID, adv.AdvisoryID, t) != nil {
				continue
			}
			if t.Cmp(fixBy) > 0 {
				total += base * 5
			} else {
				total += base
			}
		}
		return total
	}

	// Cache per-(dep, eco, pkg, canonical_ver) upgrade evaluation (netScore, todayNetW, closedCount, newlyOpened).
	type evalCacheKey struct {
		depID string
		eco   string
		pkg   string
		canon string
	}
	evalCache := make(map[evalCacheKey]verEval)

	evalUpgrade := func(dep *Deployment, eco, pkg string, relRec *ReleaseRecord) verEval {
		ck := evalCacheKey{depID: dep.DeploymentID, eco: eco, pkg: pkg, canon: relRec.Version.Canonical}
		if ev, ok := evalCache[ck]; ok {
			return ev
		}
		dp := depPkgKey{depID: dep.DeploymentID, eco: eco, pkg: pkg}
		openExps := openByDP[dp]
		delta := deltaCache[dep.DeploymentID]

		var closedCount int
		var closedScore int64
		var closedTodayW int64
		for _, e := range openExps {
			adv := s.Advisories[e.AdvisoryID]
			if !adv.Matches(relRec.Version) {
				closedCount++
				fixBy := s.exposureFixBy(e)
				closedScore += projectedLoss(dep.DeploymentID, dep.Criticality, adv, fixBy, delta)
				closedTodayW += s.exposureWeightOnDay(e, day)
			}
		}

		pk := PkgKey{Ecosystem: eco, Package: pkg}
		var newlyOpened int
		var openedScore int64
		var openedTodayW int64
		for _, adv := range s.AdvisoriesByPkg[pk] {
			if adv.WithdrawnDay != nil {
				continue
			}
			if _, alreadyOpen := s.Exposures[ExposureKey{DeploymentID: dep.DeploymentID, AdvisoryID: adv.AdvisoryID}]; alreadyOpen {
				continue
			}
			if adv.Matches(relRec.Version) {
				newlyOpened++
				newFixBy := day.AddInt64(slaDays(adv.Severity))
				openedScore += projectedLoss(dep.DeploymentID, dep.Criticality, adv, newFixBy, delta)
				if s.acceptedUntilOnDay(dep.DeploymentID, adv.AdvisoryID, day) == nil {
					w := int64(dep.Criticality) * int64(adv.Severity)
					if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(day) <= 0 {
						w *= 10
					}
					if day.Cmp(newFixBy) > 0 {
						w *= 5
					}
					openedTodayW += w
				}
			}
		}

		ev := verEval{
			relRec:      relRec,
			netScore:    closedScore - openedScore,
			todayNetW:   closedTodayW - openedTodayW,
			newlyOpened: newlyOpened,
			closedCount: closedCount,
		}
		evalCache[ck] = ev
		return ev
	}

	// Track per-deployment planned upgrades and paid non-plain shared slots.
	type depEcoKey struct {
		depID string
		eco   string
	}
	plannedByDepEco := make(map[depEcoKey]map[string]*ReleaseRecord)
	takenDP := make(map[depPkgKey]bool)
	paidSlots := make(map[sharedSlotKey]bool)
	slotsUsed := 0

	// Build list of eligible (dep, eco) ecosystems that have open exposures.
	type depEcoInfo struct {
		depID     string
		eco       string
		dep       *Deployment
		installed map[string]*ReleaseRecord // pkg -> currently installed release record
		openPkgs  []string                  // sorted packages with >= 1 open exposure
	}
	depEcoMap := make(map[depEcoKey]*depEcoInfo)
	for dp := range openByDP {
		dk := depEcoKey{depID: dp.depID, eco: dp.eco}
		info := depEcoMap[dk]
		if info == nil {
			dep := s.Deployments[dp.depID]
			inst := make(map[string]*ReleaseRecord)
			for pk, ver := range dep.Packages {
				if pk.Ecosystem == dp.eco {
					inst[pk.Package] = s.Releases[pk][ver.Canonical]
				}
			}
			info = &depEcoInfo{
				depID:     dp.depID,
				eco:       dp.eco,
				dep:       dep,
				installed: inst,
			}
			depEcoMap[dk] = info
		}
		info.openPkgs = append(info.openPkgs, dp.pkg)
	}
	depEcoList := make([]*depEcoInfo, 0, len(depEcoMap))
	for _, info := range depEcoMap {
		sort.Strings(info.openPkgs)
		depEcoList = append(depEcoList, info)
	}
	sort.Slice(depEcoList, func(i, j int) bool {
		if depEcoList[i].depID != depEcoList[j].depID {
			return depEcoList[i].depID < depEcoList[j].depID
		}
		return depEcoList[i].eco < depEcoList[j].eco
	})

	// Helper: check if adding a single upgrade (pkg -> relRec) to plannedByDepEco[dk] satisfies Rule 3 standalone.
	standaloneValid := func(info *depEcoInfo, pkg string, relRec *ReleaseRecord) bool {
		existing := plannedByDepEco[depEcoKey{depID: info.depID, eco: info.eco}]
		effRel := func(p string) *ReleaseRecord {
			if p == pkg {
				return relRec
			}
			if existing != nil {
				if r, ok := existing[p]; ok {
					return r
				}
			}
			return info.installed[p]
		}
		// 1. Every requirement of relRec must hold.
		for _, req := range relRec.Requires {
			tr := effRel(req.Package)
			if tr == nil || !req.Range.Contains(tr.Version) {
				return false
			}
		}
		// 2. Every requirement on pkg (from any installed package, upgraded or not) must hold.
		for p := range info.installed {
			pr := effRel(p)
			if pr == nil {
				continue
			}
			for _, req := range pr.Requires {
				if req.Package == pkg && !req.Range.Contains(relRec.Version) {
					return false
				}
			}
		}
		return true
	}

	type coordSolution struct {
		depID       string
		eco         string
		upgrades    map[string]*ReleaseRecord // pkg -> relRec (disjoint from plannedByDepEco)
		cost        int                       // marginal slot cost given paidSlots
		netScore    int64
		todayNetW   int64
		closedCount int
		key         string
	}

	makeSolKey := func(depID, eco string, ups map[string]*ReleaseRecord) string {
		pkgs := make([]string, 0, len(ups))
		for p := range ups {
			pkgs = append(pkgs, p)
		}
		sort.Strings(pkgs)
		var b []byte
		b = append(b, depID...)
		b = append(b, 0)
		b = append(b, eco...)
		for _, p := range pkgs {
			b = append(b, 0)
			b = append(b, p...)
			b = append(b, '=')
			b = append(b, ups[p].Raw...)
		}
		return string(b)
	}

	// Precomputed integer-indexed dependency graph per (dep, eco) for fast, exact coordinated solving.
	type resolvedReq struct {
		targetIdx int
		rng       Range
		sig       string
	}
	type incomingReq struct {
		srcIdx int
		rng    Range
	}
	type depEcoGraph struct {
		info        *depEcoInfo
		pkgs        []string
		pkgIdx      map[string]int
		installed   []*ReleaseRecord
		installedIn [][]incomingReq // targetIdx -> incoming reqs from installed[srcIdx]
		allInRanges [][]incomingReq // targetIdx -> deduplicated incoming reqs from installed or any valid newer[srcIdx]
		newer       [][]*ReleaseRecord
		newerEval   [][]verEval
		newerOut    [][][]resolvedReq // [p][j] -> sorted by targetIdx; releases with missing targets excluded
		maxPosGain  []int64
		undirAdj    [][]int
	}

	formatReqSig := func(targetIdx int, rng Range) string {
		var b []byte
		var numBuf [20]byte
		// Encode targetIdx
		n := targetIdx
		if n == 0 {
			b = append(b, '0')
		} else {
			pos := len(numBuf)
			for n > 0 {
				pos--
				numBuf[pos] = byte('0' + n%10)
				n /= 10
			}
			b = append(b, numBuf[pos:]...)
		}
		b = append(b, ':')
		if rng.introVer != nil {
			b = append(b, rng.introVer.Canonical...)
		} else if rng.Introduced != nil {
			b = append(b, *rng.Introduced...)
		} else {
			b = append(b, '\x01')
		}
		b = append(b, '\x02')
		if rng.fixedVer != nil {
			b = append(b, rng.fixedVer.Canonical...)
		} else if rng.Fixed != nil {
			b = append(b, *rng.Fixed...)
		} else {
			b = append(b, '\x01')
		}
		b = append(b, '\x03')
		return string(b)
	}

	graphCache := make(map[depEcoKey]*depEcoGraph)
	getGraph := func(info *depEcoInfo) *depEcoGraph {
		dk := depEcoKey{depID: info.depID, eco: info.eco}
		if g, ok := graphCache[dk]; ok {
			return g
		}
		n := len(info.installed)
		pkgs := make([]string, 0, n)
		for p := range info.installed {
			pkgs = append(pkgs, p)
		}
		sort.Strings(pkgs)
		pkgIdx := make(map[string]int, n)
		installed := make([]*ReleaseRecord, n)
		for i, p := range pkgs {
			pkgIdx[p] = i
			installed[i] = info.installed[p]
		}

		g := &depEcoGraph{
			info:        info,
			pkgs:        pkgs,
			pkgIdx:      pkgIdx,
			installed:   installed,
			installedIn: make([][]incomingReq, n),
			allInRanges: make([][]incomingReq, n),
			newer:       make([][]*ReleaseRecord, n),
			newerEval:   make([][]verEval, n),
			newerOut:    make([][][]resolvedReq, n),
			maxPosGain:  make([]int64, n),
			undirAdj:    make([][]int, n),
		}

		adjSeen := make([]map[int]bool, n)
		inSeen := make([]map[string]bool, n)
		for i := 0; i < n; i++ {
			adjSeen[i] = make(map[int]bool)
			inSeen[i] = make(map[string]bool)
		}
		addEdge := func(u, v int) {
			if u == v || u < 0 || v < 0 {
				return
			}
			if !adjSeen[u][v] {
				adjSeen[u][v] = true
				g.undirAdj[u] = append(g.undirAdj[u], v)
			}
			if !adjSeen[v][u] {
				adjSeen[v][u] = true
				g.undirAdj[v] = append(g.undirAdj[v], u)
			}
		}
		addAllIn := func(targetIdx, srcIdx int, rng Range) {
			key := formatReqSig(srcIdx, rng)
			if !inSeen[targetIdx][key] {
				inSeen[targetIdx][key] = true
				g.allInRanges[targetIdx] = append(g.allInRanges[targetIdx], incomingReq{srcIdx: srcIdx, rng: rng})
			}
		}

		for i, p := range pkgs {
			if inst := installed[i]; inst != nil {
				for _, req := range inst.Requires {
					if ti, ok := pkgIdx[req.Package]; ok {
						g.installedIn[ti] = append(g.installedIn[ti], incomingReq{srcIdx: i, rng: req.Range})
						addAllIn(ti, i, req.Range)
						addEdge(i, ti)
					}
				}
			}

			pk := PkgKey{Ecosystem: info.eco, Package: p}
			curVer := info.dep.Packages[pk]
			for _, rr := range s.ReleaseList[pk] {
				if rr.Yanked || rr.Version.Compare(curVer) <= 0 {
					continue
				}
				missing := false
				rreqs := make([]resolvedReq, 0, len(rr.Requires))
				for _, req := range rr.Requires {
					ti, ok := pkgIdx[req.Package]
					if !ok {
						missing = true
						break
					}
					rreqs = append(rreqs, resolvedReq{
						targetIdx: ti,
						rng:       req.Range,
						sig:       formatReqSig(ti, req.Range),
					})
				}
				if missing {
					continue
				}
				sort.Slice(rreqs, func(a, b int) bool {
					return rreqs[a].targetIdx < rreqs[b].targetIdx
				})
				ev := evalUpgrade(info.dep, info.eco, p, rr)
				if ev.netScore > g.maxPosGain[i] {
					g.maxPosGain[i] = ev.netScore
				}
				g.newer[i] = append(g.newer[i], rr)
				g.newerEval[i] = append(g.newerEval[i], ev)
				g.newerOut[i] = append(g.newerOut[i], rreqs)
				for _, req := range rreqs {
					addAllIn(req.targetIdx, i, req.rng)
					addEdge(i, req.targetIdx)
				}
			}
		}
		for i := 0; i < n; i++ {
			sort.Ints(g.undirAdj[i])
		}
		graphCache[dk] = g
		return g
	}

	marginalCostIdx := func(g *depEcoGraph, pIdx, rIdx int) int {
		if g.info.eco == EcoPlain {
			return 1
		}
		if paidSlots[sharedSlotKey{eco: g.info.eco, pkg: g.pkgs[pIdx], canon: g.newer[pIdx][rIdx].Version.Canonical}] {
			return 0
		}
		return 1
	}

	// Build dynamic equivalence key for candidate (pIdx, rIdx) given fixedRelIdx (-1 = unfixed).
	// Two candidates with the same (mc, unfixed outgoing reqs, unfixed incoming range satisfaction)
	// have identical Rule 3 feasibility and slot cost for EVERY possible completion of unfixed packages.
	dynCandEquivKey := func(g *depEcoGraph, pIdx, rIdx int, mc int, fixedRelIdx []int) string {
		var b []byte
		if mc == 0 {
			b = append(b, '0')
		} else {
			b = append(b, '1')
		}
		b = append(b, '|')
		for _, req := range g.newerOut[pIdx][rIdx] {
			if fixedRelIdx[req.targetIdx] < 0 {
				b = append(b, req.sig...)
			}
		}
		b = append(b, '|')
		ver := g.newer[pIdx][rIdx].Version
		for _, in := range g.allInRanges[pIdx] {
			if fixedRelIdx[in.srcIdx] < 0 {
				if in.rng.Contains(ver) {
					b = append(b, '1')
				} else {
					b = append(b, '0')
				}
			}
		}
		return string(b)
	}

	// Helper to compare ROI of two positive-score solutions (cost >= 1, or cost == 0 strictly preferred).
	betterPositiveROI := func(a, b *coordSolution) bool {
		if b == nil {
			return true
		}
		if a.cost == 0 && b.cost > 0 {
			return true
		}
		if b.cost == 0 && a.cost > 0 {
			return false
		}
		if a.cost > 0 && b.cost > 0 {
			lHi, lLo := bits.Mul64(uint64(a.netScore), uint64(b.cost))
			rHi, rLo := bits.Mul64(uint64(b.netScore), uint64(a.cost))
			if lHi != rHi {
				return lHi > rHi
			}
			if lLo != rLo {
				return lLo > rLo
			}
		}
		if a.cost != b.cost {
			return a.cost < b.cost
		}
		if a.netScore != b.netScore {
			return a.netScore > b.netScore
		}
		if a.todayNetW != b.todayNetW {
			return a.todayNetW > b.todayNetW
		}
		if a.closedCount != b.closedCount {
			return a.closedCount > b.closedCount
		}
		if len(a.upgrades) != len(b.upgrades) {
			return len(a.upgrades) < len(b.upgrades)
		}
		return a.key < b.key
	}

	betterFallbackSol := func(a, b *coordSolution) bool {
		if b == nil {
			return true
		}
		if a.netScore != b.netScore {
			return a.netScore > b.netScore
		}
		if a.cost != b.cost {
			return a.cost < b.cost
		}
		if len(a.upgrades) != len(b.upgrades) {
			return len(a.upgrades) < len(b.upgrades)
		}
		return a.key < b.key
	}

	// Exact coordinated-set solver (no node-cap truncation):
	// Uses dynamic candidate equivalence pruning, forced-singleton unit propagation,
	// 1-step forward checking, exact connected-component decomposition with 1D knapsack DP,
	// and Pareto branch-and-bound pruning.
	// Returns (bestZeroSlot, bestPaidSlot) for (g, seedIdx, seedRelIdx) within maxExtraSlots.
	// When wantPositive is true, bestPaidSlot selects the optimal positive-ROI solution (or best >=0 for non-plain);
	// when wantPositive is false (Phase 2 fallback), bestZeroSlot and bestPaidSlot pick optimal fallback solutions.
	solveCoordinatedExact := func(g *depEcoGraph, seedIdx, seedRelIdx int, maxExtraSlots int, wantPositive bool) (*coordSolution, *coordSolution) {
		n := len(g.pkgs)
		existing := plannedByDepEco[depEcoKey{depID: g.info.depID, eco: g.info.eco}]

		fixedRelIdx := make([]int, n)
		for i := range fixedRelIdx {
			fixedRelIdx[i] = -1
		}
		existingCount := 0
		var existingList []int
		for p, rr := range existing {
			pi := g.pkgIdx[p]
			// Locate rr in g.newer[pi]
			found := -1
			for j, cand := range g.newer[pi] {
				if cand.Version.Canonical == rr.Version.Canonical {
					found = j
					break
				}
			}
			if found < 0 {
				return nil, nil
			}
			fixedRelIdx[pi] = found
			existingCount++
			existingList = append(existingList, pi)
		}
		sort.Ints(existingList)

		capSlots := n - existingCount
		if capSlots < 0 {
			capSlots = 0
		}
		if maxExtraSlots > capSlots {
			maxExtraSlots = capSlots
		}

		seedCost := marginalCostIdx(g, seedIdx, seedRelIdx)
		if seedCost > maxExtraSlots {
			return nil, nil
		}

		// Verify seed compatibility with existing planned upgrades.
		seedVer := g.newer[seedIdx][seedRelIdx].Version
		for _, req := range g.newerOut[seedIdx][seedRelIdx] {
			if fr := fixedRelIdx[req.targetIdx]; fr >= 0 {
				if !req.rng.Contains(g.newer[req.targetIdx][fr].Version) {
					return nil, nil
				}
			}
		}
		for _, ep := range existingList {
			for _, req := range g.newerOut[ep][fixedRelIdx[ep]] {
				if req.targetIdx == seedIdx && !req.rng.Contains(seedVer) {
					return nil, nil
				}
			}
		}

		fixedRelIdx[seedIdx] = seedRelIdx
		baseUpgrades := []int{seedIdx}
		baseCost := seedCost
		baseEv := g.newerEval[seedIdx][seedRelIdx]
		baseScore := baseEv.netScore
		baseTodayW := baseEv.todayNetW
		baseClosed := baseEv.closedCount

		// Check if candidate (vp, rIdx) is locally consistent with current fixedRelIdx and passes 1-step lookahead.
		candLocallyValid := func(vp, rIdx int, fixedList []int) bool {
			ver := g.newer[vp][rIdx].Version
			// (a) Outgoing reqs of cand against fixed packages + 1-step lookahead on unfixed targets.
			for _, req := range g.newerOut[vp][rIdx] {
				if fr := fixedRelIdx[req.targetIdx]; fr >= 0 {
					if !req.rng.Contains(g.newer[req.targetIdx][fr].Version) {
						return false
					}
				} else if inst := g.installed[req.targetIdx]; inst == nil || !req.rng.Contains(inst.Version) {
					// targetIdx will be forced to upgrade; verify >= 1 compatible newer release exists.
					hasCompat := false
					for tj, tr := range g.newer[req.targetIdx] {
						if !req.rng.Contains(tr.Version) {
							continue
						}
						tOk := true
						for _, treq := range g.newerOut[req.targetIdx][tj] {
							if treq.targetIdx == vp && !treq.rng.Contains(ver) {
								tOk = false
								break
							}
						}
						if tOk {
							hasCompat = true
							break
						}
					}
					if !hasCompat {
						return false
					}
				}
			}
			// (b) Outgoing reqs of fixed packages onto vp must hold for cand.
			for _, fp := range fixedList {
				for _, req := range g.newerOut[fp][fixedRelIdx[fp]] {
					if req.targetIdx == vp && !req.rng.Contains(ver) {
						return false
					}
				}
			}
			// (c) 1-step lookahead on unfixed packages whose installed version violates cand.
			for _, in := range g.installedIn[vp] {
				if fixedRelIdx[in.srcIdx] >= 0 || in.rng.Contains(ver) {
					continue
				}
				hasCompat := false
				for sj := range g.newer[in.srcIdx] {
					sOk := true
					for _, sreq := range g.newerOut[in.srcIdx][sj] {
						if sreq.targetIdx == vp && !sreq.rng.Contains(ver) {
							sOk = false
							break
						}
					}
					if sOk {
						hasCompat = true
						break
					}
				}
				if !hasCompat {
					return false
				}
			}
			return true
		}

		// Collect dynamic-equivalence-pruned valid candidate indices for vp within remBudget.
		// Also returns whether any locally valid candidate was rejected solely by budget, and whether a 0-cost cand exists.
		validEquivCands := func(vp int, candPool []int, fixedList []int, remBudget int) ([]int, bool, bool) {
			bestByKey := make(map[string]int)
			var orderKeys []string
			hasZero := false
			pruned := false
			for _, rIdx := range candPool {
				if !candLocallyValid(vp, rIdx, fixedList) {
					continue
				}
				mc := marginalCostIdx(g, vp, rIdx)
				if mc > remBudget {
					pruned = true
					continue
				}
				if mc == 0 {
					hasZero = true
				}
				ek := dynCandEquivKey(g, vp, rIdx, mc, fixedRelIdx)
				if prevIdx, exists := bestByKey[ek]; !exists {
					bestByKey[ek] = rIdx
					orderKeys = append(orderKeys, ek)
				} else if isBetterVersion(g.newerEval[vp][rIdx], g.newerEval[vp][prevIdx]) {
					bestByKey[ek] = rIdx
				}
			}
			if len(orderKeys) == 0 {
				return nil, hasZero, pruned
			}
			res := make([]int, 0, len(orderKeys))
			for _, ek := range orderKeys {
				res = append(res, bestByKey[ek])
			}
			sort.Slice(res, func(i, j int) bool {
				ci := marginalCostIdx(g, vp, res[i])
				cj := marginalCostIdx(g, vp, res[j])
				if ci != cj {
					return ci < cj
				}
				return isBetterVersion(g.newerEval[vp][res[i]], g.newerEval[vp][res[j]])
			})
			return res, hasZero, pruned
		}

		allFixedList := make([]int, 0, len(existingList)+len(baseUpgrades))
		allFixedList = append(allFixedList, existingList...)
		allFixedList = append(allFixedList, seedIdx)

		buildSol := func(chosenPairs []int) *coordSolution {
			ups := make(map[string]*ReleaseRecord, len(baseUpgrades)+len(chosenPairs)/2)
			cost := baseCost
			score := baseScore
			todayW := baseTodayW
			closed := baseClosed
			for _, p := range baseUpgrades {
				ups[g.pkgs[p]] = g.newer[p][fixedRelIdx[p]]
			}
			for i := 0; i < len(chosenPairs); i += 2 {
				p := chosenPairs[i]
				rIdx := chosenPairs[i+1]
				ups[g.pkgs[p]] = g.newer[p][rIdx]
				cost += marginalCostIdx(g, p, rIdx)
				ev := g.newerEval[p][rIdx]
				score += ev.netScore
				todayW += ev.todayNetW
				closed += ev.closedCount
			}
			return &coordSolution{
				depID:       g.info.depID,
				eco:         g.info.eco,
				upgrades:    ups,
				cost:        cost,
				netScore:    score,
				todayNetW:   todayW,
				closedCount: closed,
				key:         makeSolKey(g.info.depID, g.info.eco, ups),
			}
		}

		// Step A: Forced-singleton unit propagation loop.
		allNewerPool := func(p int) []int {
			m := len(g.newer[p])
			out := make([]int, m)
			for j := 0; j < m; j++ {
				out[j] = j
			}
			return out
		}

		var rootViolated []int
		for {
			violMark := make([]bool, n)
			rootViolated = rootViolated[:0]
			for _, fp := range allFixedList {
				fr := fixedRelIdx[fp]
				fVer := g.newer[fp][fr].Version
				for _, req := range g.newerOut[fp][fr] {
					if tfr := fixedRelIdx[req.targetIdx]; tfr >= 0 {
						if !req.rng.Contains(g.newer[req.targetIdx][tfr].Version) {
							return nil, nil
						}
					} else if inst := g.installed[req.targetIdx]; inst == nil || !req.rng.Contains(inst.Version) {
						if !violMark[req.targetIdx] {
							violMark[req.targetIdx] = true
							rootViolated = append(rootViolated, req.targetIdx)
						}
					}
				}
				for _, in := range g.installedIn[fp] {
					if fixedRelIdx[in.srcIdx] < 0 && !in.rng.Contains(fVer) {
						if !violMark[in.srcIdx] {
							violMark[in.srcIdx] = true
							rootViolated = append(rootViolated, in.srcIdx)
						}
					}
				}
			}

			if len(rootViolated) == 0 {
				sol := buildSol(nil)
				if sol.cost == 0 {
					return sol, nil
				}
				return nil, sol
			}

			sort.Ints(rootViolated)
			remBudget := maxExtraSlots - baseCost
			if g.info.eco == EcoPlain && len(rootViolated) > remBudget {
				return nil, nil
			}

			minNeed := 0
			var forcedPairs []int
			for _, vp := range rootViolated {
				cands, hasZero, _ := validEquivCands(vp, allNewerPool(vp), allFixedList, remBudget)
				if len(cands) == 0 {
					return nil, nil
				}
				if !hasZero {
					minNeed++
					if minNeed > remBudget {
						return nil, nil
					}
				}
				if len(cands) == 1 {
					forcedPairs = append(forcedPairs, vp, cands[0])
				}
			}

			if len(forcedPairs) == 0 {
				break
			}
			// Assign all forced singletons (verifying pairwise compatibility on next iteration).
			for i := 0; i < len(forcedPairs); i += 2 {
				vp := forcedPairs[i]
				rIdx := forcedPairs[i+1]
				mc := marginalCostIdx(g, vp, rIdx)
				if baseCost+mc > maxExtraSlots {
					return nil, nil
				}
				fixedRelIdx[vp] = rIdx
				baseUpgrades = append(baseUpgrades, vp)
				allFixedList = append(allFixedList, vp)
				baseCost += mc
				ev := g.newerEval[vp][rIdx]
				baseScore += ev.netScore
				baseTodayW += ev.todayNetW
				baseClosed += ev.closedCount
			}
		}

		// Step B: Exact Connected-Component Decomposition over un-fixed packages U.
		remBudget := maxExtraSlots - baseCost
		violSet := make([]bool, n)
		for _, vp := range rootViolated {
			violSet[vp] = true
		}

		compID := make([]int, n)
		for i := range compID {
			compID[i] = -1
		}
		type compInfo struct {
			nodes   []int
			viol    []int
			minCost int
		}
		var comps []compInfo
		queue := make([]int, 0, n)
		for _, vp := range rootViolated {
			if compID[vp] >= 0 {
				continue
			}
			cid := len(comps)
			compID[vp] = cid
			queue = append(queue[:0], vp)
			var nodes []int
			var viol []int
			for head := 0; head < len(queue); head++ {
				u := queue[head]
				nodes = append(nodes, u)
				if violSet[u] {
					viol = append(viol, u)
				}
				for _, nb := range g.undirAdj[u] {
					if fixedRelIdx[nb] < 0 && compID[nb] < 0 {
						compID[nb] = cid
						queue = append(queue, nb)
					}
				}
			}
			sort.Ints(nodes)
			sort.Ints(viol)
			minC := 0
			if g.info.eco == EcoPlain {
				minC = len(viol)
			} else {
				for _, v := range viol {
					hasZ := false
					for rIdx := range g.newer[v] {
						if marginalCostIdx(g, v, rIdx) == 0 && candLocallyValid(v, rIdx, allFixedList) {
							hasZ = true
							break
						}
					}
					if !hasZ {
						minC++
					}
				}
			}
			comps = append(comps, compInfo{nodes: nodes, viol: viol, minCost: minC})
		}

		totalMinCost := 0
		for _, c := range comps {
			totalMinCost += c.minCost
		}
		if totalMinCost > remBudget {
			return nil, nil
		}

		// Solve smallest components first so UNSAT components fail immediately.
		sort.Slice(comps, func(i, j int) bool {
			if len(comps[i].nodes) != len(comps[j].nodes) {
				return len(comps[i].nodes) < len(comps[j].nodes)
			}
			return comps[i].nodes[0] < comps[j].nodes[0]
		})

		type compSol struct {
			cost        int
			netScore    int64
			todayNetW   int64
			closedCount int
			pairs       []int // flattened (pkgIdx, relIdx)
		}

		// Exact Pareto Branch-and-Bound solver for a single connected component.
		solveOneComp := func(ci compInfo, compBudget int) []*compSol {
			m := len(ci.nodes)
			if compBudget > m {
				compBudget = m
			}
			// Pre-filter candidates of each node in comp against static M_root (allFixedList).
			baseCands := make(map[int][]int, m)
			compMaxZeroPos := make(map[int]int64, m)
			compMaxPaidPos := make(map[int]int64, m)
			for _, u := range ci.nodes {
				var pool []int
				var maxZP, maxPP int64
				for rIdx := range g.newer[u] {
					if candLocallyValid(u, rIdx, allFixedList) {
						pool = append(pool, rIdx)
						sc := g.newerEval[u][rIdx].netScore
						if marginalCostIdx(g, u, rIdx) == 0 {
							if sc > maxZP {
								maxZP = sc
							}
						} else if sc > maxPP {
							maxPP = sc
						}
					}
				}
				baseCands[u] = pool
				compMaxZeroPos[u] = maxZP
				compMaxPaidPos[u] = maxPP
			}

			bestByCost := make([]*compSol, compBudget+1)
			compCurS := make([]int, 0, m)

			var dfs func(costSoFar int, scoreSoFar, todayWSoFar int64, closedSoFar int)
			dfs = func(costSoFar int, scoreSoFar, todayWSoFar int64, closedSoFar int) {
				// Find all Rule 3 violations inside this component.
				var viol []int
				violMap := make(map[int]bool, m)
				for _, v := range ci.viol {
					if fixedRelIdx[v] < 0 {
						violMap[v] = true
						viol = append(viol, v)
					}
				}
				for _, p := range compCurS {
					pr := fixedRelIdx[p]
					pVer := g.newer[p][pr].Version
					for _, req := range g.newerOut[p][pr] {
						if tfr := fixedRelIdx[req.targetIdx]; tfr >= 0 {
							if !req.rng.Contains(g.newer[req.targetIdx][tfr].Version) {
								return
							}
						} else if inst := g.installed[req.targetIdx]; inst == nil || !req.rng.Contains(inst.Version) {
							if !violMap[req.targetIdx] {
								violMap[req.targetIdx] = true
								viol = append(viol, req.targetIdx)
							}
						}
					}
					for _, in := range g.installedIn[p] {
						if fixedRelIdx[in.srcIdx] < 0 && !in.rng.Contains(pVer) {
							if !violMap[in.srcIdx] {
								violMap[in.srcIdx] = true
								viol = append(viol, in.srcIdx)
							}
						}
					}
				}

				if len(viol) == 0 {
					prev := bestByCost[costSoFar]
					nUp := len(compCurS)
					if prev == nil ||
						scoreSoFar > prev.netScore ||
						(scoreSoFar == prev.netScore && nUp < len(prev.pairs)/2) {
						pairs := make([]int, 0, nUp*2)
						for _, p := range compCurS {
							pairs = append(pairs, p, fixedRelIdx[p])
						}
						bestByCost[costSoFar] = &compSol{
							cost:        costSoFar,
							netScore:    scoreSoFar,
							todayNetW:   todayWSoFar,
							closedCount: closedSoFar,
							pairs:       pairs,
						}
					}
					return
				}

				remB := compBudget - costSoFar
				if g.info.eco == EcoPlain && len(viol) > remB {
					return
				}

				sort.Ints(viol)

				chosenVar := -1
				var chosenCands []int
				minNeed := 0
				var sumMaxViolScore int64

				for _, vp := range viol {
					cands, hasZero, _ := validEquivCands(vp, baseCands[vp], compCurS, remB)
					if len(cands) == 0 {
						return
					}
					if !hasZero {
						minNeed++
						if minNeed > remB {
							return
						}
					}
					maxV := g.newerEval[vp][cands[0]].netScore
					for _, c := range cands[1:] {
						if sc := g.newerEval[vp][c].netScore; sc > maxV {
							maxV = sc
						}
					}
					sumMaxViolScore += maxV
					if chosenVar < 0 || len(cands) < len(chosenCands) {
						chosenVar = vp
						chosenCands = cands
					}
				}

				// Exact Pareto branch-and-bound pruning.
				lbCost := costSoFar + minNeed
				lbLen := len(compCurS) + len(viol)
				extraSlots := remB - minNeed
				var sumPosOther int64
				var paidExtras []int64
				for _, u := range ci.nodes {
					if fixedRelIdx[u] < 0 && !violMap[u] {
						zp := compMaxZeroPos[u]
						sumPosOther += zp
						if extraSlots > 0 && compMaxPaidPos[u] > zp {
							paidExtras = append(paidExtras, compMaxPaidPos[u]-zp)
						}
					}
				}
				if len(paidExtras) > 0 {
					if len(paidExtras) > extraSlots {
						sort.Slice(paidExtras, func(i, j int) bool { return paidExtras[i] > paidExtras[j] })
						paidExtras = paidExtras[:extraSlots]
					}
					for _, d := range paidExtras {
						sumPosOther += d
					}
				}
				ubScore := scoreSoFar + sumMaxViolScore + sumPosOther
				for c0 := 0; c0 <= lbCost; c0++ {
					b := bestByCost[c0]
					if b == nil {
						continue
					}
					// Keep 0-cost negative solutions from pruning c > 0 solutions needed by Phase 2 Rule 4 fallback.
					if c0 == 0 && lbCost > 0 && (b.netScore < 0 || (baseCost == 0 && baseScore+b.netScore < 0)) {
						continue
					}
					if ubScore < b.netScore ||
						(ubScore == b.netScore && (c0 < lbCost || len(b.pairs)/2 <= lbLen)) {
						return
					}
				}

				for _, rIdx := range chosenCands {
					mc := marginalCostIdx(g, chosenVar, rIdx)
					ev := g.newerEval[chosenVar][rIdx]
					fixedRelIdx[chosenVar] = rIdx
					compCurS = append(compCurS, chosenVar)
					dfs(costSoFar+mc, scoreSoFar+ev.netScore, todayWSoFar+ev.todayNetW, closedSoFar+ev.closedCount)
					compCurS = compCurS[:len(compCurS)-1]
					fixedRelIdx[chosenVar] = -1
				}
			}

			dfs(0, 0, 0, 0)
			var pareto []*compSol
			for _, cs := range bestByCost {
				if cs != nil {
					pareto = append(pareto, cs)
				}
			}
			return pareto
		}

		// Solve each component and combine via exact 1D knapsack DP over cost 0..remBudget.
		type dpState struct {
			valid       bool
			netScore    int64
			todayNetW   int64
			closedCount int
			pairs       []int
		}
		dp := make([]dpState, remBudget+1)
		dp[0] = dpState{valid: true}

		remainingMin := totalMinCost
		for _, ci := range comps {
			remainingMin -= ci.minCost
			compBudget := remBudget - remainingMin
			pareto := solveOneComp(ci, compBudget)
			if len(pareto) == 0 {
				return nil, nil
			}
			nextDP := make([]dpState, remBudget+1)
			anyValid := false
			for cPrev := 0; cPrev <= remBudget; cPrev++ {
				if !dp[cPrev].valid {
					continue
				}
				for _, cs := range pareto {
					cNew := cPrev + cs.cost
					if cNew > remBudget {
						continue
					}
					sc := dp[cPrev].netScore + cs.netScore
					nPairs := len(dp[cPrev].pairs) + len(cs.pairs)
					if !nextDP[cNew].valid ||
						sc > nextDP[cNew].netScore ||
						(sc == nextDP[cNew].netScore && nPairs < len(nextDP[cNew].pairs)) {
						combined := make([]int, 0, nPairs)
						combined = append(combined, dp[cPrev].pairs...)
						combined = append(combined, cs.pairs...)
						nextDP[cNew] = dpState{
							valid:       true,
							netScore:    sc,
							todayNetW:   dp[cPrev].todayNetW + cs.todayNetW,
							closedCount: dp[cPrev].closedCount + cs.closedCount,
							pairs:       combined,
						}
						anyValid = true
					}
				}
			}
			if !anyValid {
				return nil, nil
			}
			dp = nextDP
		}

		var bestZero, bestPaid, bestNonNegPaid *coordSolution
		for c := 0; c <= remBudget; c++ {
			if !dp[c].valid {
				continue
			}
			sol := buildSol(dp[c].pairs)
			if sol.cost == 0 {
				if betterFallbackSol(sol, bestZero) {
					bestZero = sol
				}
			} else if wantPositive {
				if sol.netScore > 0 {
					if betterPositiveROI(sol, bestPaid) {
						bestPaid = sol
					}
				} else if g.info.eco != EcoPlain && sol.netScore == 0 {
					if betterFallbackSol(sol, bestNonNegPaid) {
						bestNonNegPaid = sol
					}
				}
			} else {
				if betterFallbackSol(sol, bestPaid) {
					bestPaid = sol
				}
			}
		}
		if wantPositive && bestPaid == nil {
			bestPaid = bestNonNegPaid
		}
		return bestZero, bestPaid
	}

	// Group non-standalone seed candidates for (g, pkgIdx) into exact structural equivalence classes
	// so identical seed releases (e.g. app@2.0..11.0 with identical requires/incoming/cost) are solved ONCE.
	type seedEquivGroup struct {
		repIdx  int
		allIdxs []int
		mc      int
	}
	groupNonStandaloneSeeds := func(g *depEcoGraph, seedIdx int, seedRelIdxs []int) []seedEquivGroup {
		existing := plannedByDepEco[depEcoKey{depID: g.info.depID, eco: g.info.eco}]
		fixedRelIdx := make([]int, len(g.pkgs))
		for i := range fixedRelIdx {
			fixedRelIdx[i] = -1
		}
		for p, rr := range existing {
			pi := g.pkgIdx[p]
			for j, cand := range g.newer[pi] {
				if cand.Version.Canonical == rr.Version.Canonical {
					fixedRelIdx[pi] = j
					break
				}
			}
		}
		byKey := make(map[string]int, len(seedRelIdxs))
		var groups []seedEquivGroup
		for _, rIdx := range seedRelIdxs {
			mc := marginalCostIdx(g, seedIdx, rIdx)
			ek := dynCandEquivKey(g, seedIdx, rIdx, mc, fixedRelIdx)
			if gi, ok := byKey[ek]; !ok {
				byKey[ek] = len(groups)
				groups = append(groups, seedEquivGroup{
					repIdx:  rIdx,
					allIdxs: []int{rIdx},
					mc:      mc,
				})
			} else {
				groups[gi].allIdxs = append(groups[gi].allIdxs, rIdx)
				if isBetterVersion(g.newerEval[seedIdx][rIdx], g.newerEval[seedIdx][groups[gi].repIdx]) {
					groups[gi].repIdx = rIdx
				}
			}
		}
		return groups
	}

	// Helper to commit a single-deployment coordinated solution S.
	applySolution := func(sol *coordSolution) {
		dk := depEcoKey{depID: sol.depID, eco: sol.eco}
		if plannedByDepEco[dk] == nil {
			plannedByDepEco[dk] = make(map[string]*ReleaseRecord)
		}
		for pkg, relRec := range sol.upgrades {
			dp := depPkgKey{depID: sol.depID, eco: sol.eco, pkg: pkg}
			takenDP[dp] = true
			plannedByDepEco[dk][pkg] = relRec
			if sol.eco == EcoPlain {
				slotsUsed++
			} else {
				sk := sharedSlotKey{eco: sol.eco, pkg: pkg, canon: relRec.Version.Canonical}
				if !paidSlots[sk] {
					paidSlots[sk] = true
					slotsUsed++
				}
			}
		}
	}

	// 2. Phase 1: Positive-ROI selection (free 0-slot piggybacks, shared-slot bundles, standalone & coordinated sets).
	for {
		remSlots := slots - slotsUsed

		// First: check for any free (0-slot) positive-score standalone or coordinated upgrade (works even when remSlots == 0!).
		var bestFree *coordSolution
		for _, info := range depEcoList {
			if info.eco == EcoPlain {
				continue
			}
			for _, pkg := range info.openPkgs {
				dp := depPkgKey{depID: info.depID, eco: info.eco, pkg: pkg}
				if takenDP[dp] {
					continue
				}
				pk := PkgKey{Ecosystem: info.eco, Package: pkg}
				curVer := info.dep.Packages[pk]
				var paidNonStandalone []int
				var g *depEcoGraph
				var seedIdx int
				for _, relRec := range s.ReleaseList[pk] {
					if relRec.Yanked || relRec.Version.Compare(curVer) <= 0 {
						continue
					}
					if !paidSlots[sharedSlotKey{eco: info.eco, pkg: pkg, canon: relRec.Version.Canonical}] {
						continue
					}
					ev := evalUpgrade(info.dep, info.eco, pkg, relRec)
					if ev.closedCount == 0 {
						continue
					}
					if standaloneValid(info, pkg, relRec) {
						if ev.netScore <= 0 {
							continue
						}
						ups := map[string]*ReleaseRecord{pkg: relRec}
						sol := &coordSolution{
							depID:       info.depID,
							eco:         info.eco,
							upgrades:    ups,
							cost:        0,
							netScore:    ev.netScore,
							todayNetW:   ev.todayNetW,
							closedCount: ev.closedCount,
							key:         makeSolKey(info.depID, info.eco, ups),
						}
						if bestFree == nil ||
							sol.netScore > bestFree.netScore ||
							(sol.netScore == bestFree.netScore && sol.todayNetW > bestFree.todayNetW) ||
							(sol.netScore == bestFree.netScore && sol.todayNetW == bestFree.todayNetW && sol.key < bestFree.key) {
							bestFree = sol
						}
					} else {
						if g == nil {
							g = getGraph(info)
							seedIdx = g.pkgIdx[pkg]
						}
						for j, cand := range g.newer[seedIdx] {
							if cand.Version.Canonical == relRec.Version.Canonical {
								paidNonStandalone = append(paidNonStandalone, j)
								break
							}
						}
					}
				}
				if len(paidNonStandalone) > 0 {
					for _, grp := range groupNonStandaloneSeeds(g, seedIdx, paidNonStandalone) {
						sol, _ := solveCoordinatedExact(g, seedIdx, grp.repIdx, 0, true)
						if sol == nil || sol.netScore <= 0 {
							continue
						}
						if bestFree == nil ||
							sol.netScore > bestFree.netScore ||
							(sol.netScore == bestFree.netScore && sol.todayNetW > bestFree.todayNetW) ||
							(sol.netScore == bestFree.netScore && sol.todayNetW == bestFree.todayNetW && sol.key < bestFree.key) {
							bestFree = sol
						}
					}
				}
			}
		}
		if bestFree != nil {
			applySolution(bestFree)
			continue
		}

		if remSlots <= 0 {
			break
		}

		// Compare all positive-score moves costing 1..remSlots by netScore / cost (exact 128-bit cross-multiplication).
		type moveChoice struct {
			kind       int // 0=standalone shared bundle, 1=single-dep solution, 2=multi-dep coordinated shared bundle
			bundleSK   sharedSlotKey
			bundleRel  *ReleaseRecord
			bundleDeps []*depEcoInfo
			sol        *coordSolution
			coordSols  []*coordSolution
			score      int64
			cost       int64
			todayW     int64
			closed     int
			key        string
		}

		betterMove := func(a, b moveChoice) bool {
			// Exact 128-bit ROI comparison: a.score / a.cost > b.score / b.cost (both costs >= 1, both scores > 0).
			lHi, lLo := bits.Mul64(uint64(a.score), uint64(b.cost))
			rHi, rLo := bits.Mul64(uint64(b.score), uint64(a.cost))
			if lHi != rHi {
				return lHi > rHi
			}
			if lLo != rLo {
				return lLo > rLo
			}
			if a.score != b.score {
				return a.score > b.score
			}
			if a.todayW != b.todayW {
				return a.todayW > b.todayW
			}
			if a.closed != b.closed {
				return a.closed > b.closed
			}
			return a.key < b.key
		}

		hasBest := false
		var bestMove moveChoice

		// Candidate A: Shared-slot standalone bundles (cost = 1) for wren/heron/crane.
		type bundleAccum struct {
			relRec *ReleaseRecord
			deps   []*depEcoInfo
			score  int64
			todayW int64
			closed int
			hasPos bool
		}
		bundles := make(map[sharedSlotKey]*bundleAccum)

		// Candidate C: Multi-deployment coordinated shared-slot bundles for wren/heron/crane
		// (e.g. fleet of deployments needing {libz->2.0.0, api->2.0.0} share those exact 2 slots).
		type coordBundleAccum struct {
			cost    int64
			sols    []*coordSolution
			seenDep map[string]bool
			score   int64
			todayW  int64
			closed  int
			hasPos  bool
		}
		coordBundles := make(map[string]*coordBundleAccum)

		makeCoordBundleKey := func(eco string, ups map[string]*ReleaseRecord) string {
			pkgs := make([]string, 0, len(ups))
			for p := range ups {
				pkgs = append(pkgs, p)
			}
			sort.Strings(pkgs)
			var b []byte
			b = append(b, eco...)
			for _, p := range pkgs {
				b = append(b, 0)
				b = append(b, p...)
				b = append(b, '=')
				b = append(b, ups[p].Version.Canonical...)
			}
			return string(b)
		}

		addCoordBundleSol := func(info *depEcoInfo, sol *coordSolution) {
			cbk := makeCoordBundleKey(info.eco, sol.upgrades)
			acc := coordBundles[cbk]
			if acc == nil {
				acc = &coordBundleAccum{
					cost:    int64(sol.cost),
					seenDep: make(map[string]bool),
				}
				coordBundles[cbk] = acc
			}
			if !acc.seenDep[info.depID] {
				acc.seenDep[info.depID] = true
				acc.sols = append(acc.sols, sol)
				acc.score += sol.netScore
				acc.todayW += sol.todayNetW
				acc.closed += sol.closedCount
				if sol.netScore > 0 {
					acc.hasPos = true
				}
			}
		}

		type pendingCoordAlt struct {
			info    *depEcoInfo
			g       *depEcoGraph
			seedIdx int
			repIdx  int
			allIdxs []int
			sol     *coordSolution
		}
		var pendingAlts []pendingCoordAlt
		repCoordKeys := make(map[sharedSlotKey]bool)

		for _, info := range depEcoList {
			for _, pkg := range info.openPkgs {
				dp := depPkgKey{depID: info.depID, eco: info.eco, pkg: pkg}
				if takenDP[dp] {
					continue
				}
				pk := PkgKey{Ecosystem: info.eco, Package: pkg}
				curVer := info.dep.Packages[pk]

				var bestStandaloneSol *coordSolution
				var nonStandaloneCanon []string

				for _, relRec := range s.ReleaseList[pk] {
					if relRec.Yanked || relRec.Version.Compare(curVer) <= 0 {
						continue
					}
					ev := evalUpgrade(info.dep, info.eco, pkg, relRec)
					if ev.closedCount == 0 {
						continue
					}

					if standaloneValid(info, pkg, relRec) {
						if info.eco != EcoPlain {
							sk := sharedSlotKey{eco: info.eco, pkg: pkg, canon: relRec.Version.Canonical}
							if !paidSlots[sk] && ev.netScore >= 0 {
								acc := bundles[sk]
								if acc == nil {
									acc = &bundleAccum{relRec: relRec}
									bundles[sk] = acc
								}
								acc.deps = append(acc.deps, info)
								acc.score += ev.netScore
								acc.todayW += ev.todayNetW
								acc.closed += ev.closedCount
								if ev.netScore > 0 {
									acc.hasPos = true
								}
							}
						} else if ev.netScore > 0 {
							ups := map[string]*ReleaseRecord{pkg: relRec}
							sol := &coordSolution{
								depID:       info.depID,
								eco:         info.eco,
								upgrades:    ups,
								cost:        1,
								netScore:    ev.netScore,
								todayNetW:   ev.todayNetW,
								closedCount: ev.closedCount,
								key:         makeSolKey(info.depID, info.eco, ups),
							}
							if bestStandaloneSol == nil ||
								sol.netScore > bestStandaloneSol.netScore ||
								(sol.netScore == bestStandaloneSol.netScore && sol.todayNetW > bestStandaloneSol.todayNetW) ||
								(sol.netScore == bestStandaloneSol.netScore && sol.todayNetW == bestStandaloneSol.todayNetW && sol.key < bestStandaloneSol.key) {
								bestStandaloneSol = sol
							}
						}
					} else {
						nonStandaloneCanon = append(nonStandaloneCanon, relRec.Version.Canonical)
					}
				}

				if len(nonStandaloneCanon) > 0 {
					g := getGraph(info)
					seedIdx := g.pkgIdx[pkg]
					canonWanted := make(map[string]bool, len(nonStandaloneCanon))
					for _, c := range nonStandaloneCanon {
						canonWanted[c] = true
					}
					var seedIdxs []int
					for j, rr := range g.newer[seedIdx] {
						if canonWanted[rr.Version.Canonical] {
							seedIdxs = append(seedIdxs, j)
						}
					}
					for _, grp := range groupNonStandaloneSeeds(g, seedIdx, seedIdxs) {
						_, sol := solveCoordinatedExact(g, seedIdx, grp.repIdx, remSlots, true)
						if sol != nil && sol.cost > 0 {
							if info.eco != EcoPlain && sol.netScore >= 0 {
								addCoordBundleSol(info, sol)
								repCoordKeys[sharedSlotKey{eco: info.eco, pkg: pkg, canon: g.newer[seedIdx][grp.repIdx].Version.Canonical}] = true
								if len(depEcoList) > 1 && len(grp.allIdxs) > 1 {
									pendingAlts = append(pendingAlts, pendingCoordAlt{
										info:    info,
										g:       g,
										seedIdx: seedIdx,
										repIdx:  grp.repIdx,
										allIdxs: grp.allIdxs,
										sol:     sol,
									})
								}
							} else if sol.netScore > 0 {
								mc := moveChoice{
									kind:   1,
									sol:    sol,
									score:  sol.netScore,
									cost:   int64(sol.cost),
									todayW: sol.todayNetW,
									closed: sol.closedCount,
									key:    "2\x00" + sol.key,
								}
								if !hasBest || betterMove(mc, bestMove) {
									bestMove = mc
									hasBest = true
								}
							}
						}
					}
				}

				if bestStandaloneSol != nil {
					mc := moveChoice{
						kind:   1,
						sol:    bestStandaloneSol,
						score:  bestStandaloneSol.netScore,
						cost:   1,
						todayW: bestStandaloneSol.todayNetW,
						closed: bestStandaloneSol.closedCount,
						key:    "1\x00" + bestStandaloneSol.key,
					}
					if !hasBest || betterMove(mc, bestMove) {
						bestMove = mc
						hasBest = true
					}
				}
			}
		}

		// Register equivalent alt seed versions for multi-deployment non-plain shared-slot bundling
		// whenever another deployment selected that canonical version as its representative.
		for _, pa := range pendingAlts {
			repEv := pa.g.newerEval[pa.seedIdx][pa.repIdx]
			seedPkg := pa.g.pkgs[pa.seedIdx]
			for _, altIdx := range pa.allIdxs {
				if altIdx == pa.repIdx {
					continue
				}
				altRel := pa.g.newer[pa.seedIdx][altIdx]
				if !repCoordKeys[sharedSlotKey{eco: pa.info.eco, pkg: seedPkg, canon: altRel.Version.Canonical}] {
					continue
				}
				altEv := pa.g.newerEval[pa.seedIdx][altIdx]
				altScore := pa.sol.netScore - repEv.netScore + altEv.netScore
				if altScore < 0 {
					continue
				}
				altUps := make(map[string]*ReleaseRecord, len(pa.sol.upgrades))
				for k, v := range pa.sol.upgrades {
					altUps[k] = v
				}
				altUps[seedPkg] = altRel
				altSol := &coordSolution{
					depID:       pa.sol.depID,
					eco:         pa.sol.eco,
					upgrades:    altUps,
					cost:        pa.sol.cost,
					netScore:    altScore,
					todayNetW:   pa.sol.todayNetW - repEv.todayNetW + altEv.todayNetW,
					closedCount: pa.sol.closedCount - repEv.closedCount + altEv.closedCount,
					key:         makeSolKey(pa.sol.depID, pa.sol.eco, altUps),
				}
				addCoordBundleSol(pa.info, altSol)
			}
		}

		for sk, acc := range bundles {
			if !acc.hasPos || acc.score <= 0 {
				continue
			}
			mc := moveChoice{
				kind:       0,
				bundleSK:   sk,
				bundleRel:  acc.relRec,
				bundleDeps: acc.deps,
				score:      acc.score,
				cost:       1,
				todayW:     acc.todayW,
				closed:     acc.closed,
				key:        "0\x00" + sk.eco + "\x00" + sk.pkg + "\x00" + acc.relRec.Raw,
			}
			if !hasBest || betterMove(mc, bestMove) {
				bestMove = mc
				hasBest = true
			}
		}

		for cbk, acc := range coordBundles {
			if !acc.hasPos || acc.score <= 0 {
				continue
			}
			mc := moveChoice{
				kind:      2,
				coordSols: acc.sols,
				score:     acc.score,
				cost:      acc.cost,
				todayW:    acc.todayW,
				closed:    acc.closed,
				key:       "3\x00" + cbk,
			}
			if !hasBest || betterMove(mc, bestMove) {
				bestMove = mc
				hasBest = true
			}
		}

		if !hasBest {
			break
		}

		switch bestMove.kind {
		case 0:
			paidSlots[bestMove.bundleSK] = true
			slotsUsed++
			for _, info := range bestMove.bundleDeps {
				dp := depPkgKey{depID: info.depID, eco: bestMove.bundleSK.eco, pkg: bestMove.bundleSK.pkg}
				if takenDP[dp] {
					continue
				}
				takenDP[dp] = true
				dk := depEcoKey{depID: info.depID, eco: bestMove.bundleSK.eco}
				if plannedByDepEco[dk] == nil {
					plannedByDepEco[dk] = make(map[string]*ReleaseRecord)
				}
				plannedByDepEco[dk][bestMove.bundleSK.pkg] = bestMove.bundleRel
			}
		case 1:
			applySolution(bestMove.sol)
		case 2:
			for _, sol := range bestMove.coordSols {
				applySolution(sol)
			}
		}
	}

	// 3. Phase 2 (Strict Rule 4 fallback): never leave slotsUsed < slots if ANY valid single-deployment
	// coordinated set S within remaining slots would close an open exposure (including severity == 0 or netScore <= 0).
	for slotsUsed < slots {
		remSlots := slots - slotsUsed

		// Pass A: try any valid non-negative 0-cost set first, then any valid 1..remSlots set (highest netScore, lowest cost).
		var bestNewSlot *coordSolution
		var bestZeroSlot *coordSolution

		considerZero := func(sol *coordSolution) {
			if sol == nil {
				return
			}
			if bestZeroSlot == nil ||
				sol.netScore > bestZeroSlot.netScore ||
				(sol.netScore == bestZeroSlot.netScore && len(sol.upgrades) < len(bestZeroSlot.upgrades)) ||
				(sol.netScore == bestZeroSlot.netScore && len(sol.upgrades) == len(bestZeroSlot.upgrades) && sol.key < bestZeroSlot.key) {
				bestZeroSlot = sol
			}
		}
		considerPaid := func(sol *coordSolution) {
			if sol == nil {
				return
			}
			if bestNewSlot == nil ||
				sol.netScore > bestNewSlot.netScore ||
				(sol.netScore == bestNewSlot.netScore && sol.cost < bestNewSlot.cost) ||
				(sol.netScore == bestNewSlot.netScore && sol.cost == bestNewSlot.cost && len(sol.upgrades) < len(bestNewSlot.upgrades)) ||
				(sol.netScore == bestNewSlot.netScore && sol.cost == bestNewSlot.cost && len(sol.upgrades) == len(bestNewSlot.upgrades) && sol.key < bestNewSlot.key) {
				bestNewSlot = sol
			}
		}

		for _, info := range depEcoList {
			for _, pkg := range info.openPkgs {
				dp := depPkgKey{depID: info.depID, eco: info.eco, pkg: pkg}
				if takenDP[dp] {
					continue
				}
				pk := PkgKey{Ecosystem: info.eco, Package: pkg}
				curVer := info.dep.Packages[pk]
				var nonStandaloneCanon []string
				for _, relRec := range s.ReleaseList[pk] {
					if relRec.Yanked || relRec.Version.Compare(curVer) <= 0 {
						continue
					}
					ev := evalUpgrade(info.dep, info.eco, pkg, relRec)
					if ev.closedCount == 0 {
						continue
					}
					if standaloneValid(info, pkg, relRec) {
						cost := 1
						if info.eco != EcoPlain && paidSlots[sharedSlotKey{eco: info.eco, pkg: pkg, canon: relRec.Version.Canonical}] {
							cost = 0
						}
						if cost > remSlots {
							continue
						}
						ups := map[string]*ReleaseRecord{pkg: relRec}
						sol := &coordSolution{
							depID:       info.depID,
							eco:         info.eco,
							upgrades:    ups,
							cost:        cost,
							netScore:    ev.netScore,
							todayNetW:   ev.todayNetW,
							closedCount: ev.closedCount,
							key:         makeSolKey(info.depID, info.eco, ups),
						}
						if cost == 0 {
							considerZero(sol)
						} else {
							considerPaid(sol)
						}
					} else {
						nonStandaloneCanon = append(nonStandaloneCanon, relRec.Version.Canonical)
					}
				}
				if len(nonStandaloneCanon) > 0 {
					g := getGraph(info)
					seedIdx := g.pkgIdx[pkg]
					canonWanted := make(map[string]bool, len(nonStandaloneCanon))
					for _, c := range nonStandaloneCanon {
						canonWanted[c] = true
					}
					var seedIdxs []int
					for j, rr := range g.newer[seedIdx] {
						if canonWanted[rr.Version.Canonical] {
							seedIdxs = append(seedIdxs, j)
						}
					}
					for _, grp := range groupNonStandaloneSeeds(g, seedIdx, seedIdxs) {
						zSol, pSol := solveCoordinatedExact(g, seedIdx, grp.repIdx, remSlots, false)
						considerZero(zSol)
						considerPaid(pSol)
					}
				}
			}
		}

		// Prefer free non-negative sets first, then new-slot sets (so we fill slot budget with minimum negative impact),
		// and finally free negative-score sets if no new-slot set exists (preserving Rule 4 with exact shared-slot accounting).
		if bestZeroSlot != nil && bestZeroSlot.netScore >= 0 {
			applySolution(bestZeroSlot)
			continue
		}
		if bestNewSlot != nil {
			applySolution(bestNewSlot)
			continue
		}
		if bestZeroSlot != nil {
			applySolution(bestZeroSlot)
			continue
		}
		break
	}

	// Materialize final upgrades in deterministic order: (deployment_id, ecosystem, package).
	upgrades := make([]Upgrade, 0)
	for dk, ups := range plannedByDepEco {
		for pkg, relRec := range ups {
			upgrades = append(upgrades, Upgrade{
				DeploymentID: dk.depID,
				Ecosystem:    dk.eco,
				Package:      pkg,
				Version:      relRec.Raw,
			})
		}
	}
	sort.Slice(upgrades, func(i, j int) bool {
		if upgrades[i].DeploymentID != upgrades[j].DeploymentID {
			return upgrades[i].DeploymentID < upgrades[j].DeploymentID
		}
		if upgrades[i].Ecosystem != upgrades[j].Ecosystem {
			return upgrades[i].Ecosystem < upgrades[j].Ecosystem
		}
		return upgrades[i].Package < upgrades[j].Package
	})
	return upgrades
}

// computeStage2Plan reproduces the exact accepted Stage 2 (rev 14251f6) shared-slot planner
// so Stage 3 POST /_test/import strictly verifies imported Stage 2 plan_created events.
func (s *State) computeStage2Plan(day Day, slots int) []Upgrade {
	if slots == 0 {
		return []Upgrade{}
	}
	dow := day.Mod7()

	eligibleDep := make(map[string]bool, len(s.Deployments))
	deltaCache := make(map[string]int64, len(s.Deployments))
	openByDP := make(map[depPkgKey][]*Exposure)

	for _, exp := range s.Exposures {
		ok, checked := eligibleDep[exp.DeploymentID]
		if !checked {
			dep := s.Deployments[exp.DeploymentID]
			if dep.IsFrozenOn(day) {
				eligibleDep[exp.DeploymentID] = false
				continue
			}
			var winSet [7]bool
			for _, w := range dep.Windows {
				winSet[w] = true
			}
			if !winSet[dow] {
				eligibleDep[exp.DeploymentID] = false
				continue
			}
			eligibleDep[exp.DeploymentID] = true
			ok = true

			delta := int64(30)
			for k := int64(1); k <= 30; k++ {
				if winSet[(dow+int(k))%7] && !dep.IsFrozenOn(day.AddInt64(k)) {
					delta = k
					break
				}
			}
			deltaCache[exp.DeploymentID] = delta
		}
		if !ok {
			continue
		}
		dp := depPkgKey{depID: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}
		openByDP[dp] = append(openByDP[dp], exp)
	}

	if len(openByDP) == 0 {
		return []Upgrade{}
	}

	projectedLoss := func(crit int, adv *Advisory, fixBy Day, delta int64) int64 {
		var expMult int64
		if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(day) <= 0 {
			expMult = 10000
		} else {
			expMult = int64(1000 + 3*adv.Likelihood)
		}
		base := int64(crit) * int64(adv.Severity) * expMult
		var total int64
		for k := int64(0); k < delta; k++ {
			t := day.AddInt64(k)
			if t.Cmp(fixBy) > 0 {
				total += base * 5
			} else {
				total += base
			}
		}
		return total
	}

	type sharedDepEval struct {
		dp          depPkgKey
		netScore    int64
		todayNetW   int64
		newlyOpened int
		closedCount int
	}

	type plainCand struct {
		dp   depPkgKey
		best verEval
	}

	type sharedBucket struct {
		sk     sharedSlotKey
		relRec *ReleaseRecord
		evals  []sharedDepEval
	}

	bestPerDP := make(map[depPkgKey]verEval, len(openByDP))
	var plainCands []plainCand
	sharedBuckets := make(map[sharedSlotKey]*sharedBucket)

	for dp, openExps := range openByDP {
		dep := s.Deployments[dp.depID]
		pk := PkgKey{Ecosystem: dp.eco, Package: dp.pkg}
		curVer, installed := dep.Packages[pk]
		if !installed {
			continue
		}
		relList := s.ReleaseList[pk]
		if len(relList) == 0 {
			continue
		}

		openAdvSet := make(map[string]bool, len(openExps))
		for _, e := range openExps {
			openAdvSet[e.AdvisoryID] = true
		}
		allPkgAdvs := s.AdvisoriesByPkg[pk]
		delta := deltaCache[dp.depID]

		hasBest := false
		var best verEval

		for _, relRec := range relList {
			if relRec.Yanked || relRec.Version.Compare(curVer) <= 0 {
				continue
			}

			var closedCount int
			var closedScore int64
			var closedTodayW int64
			for _, e := range openExps {
				adv := s.Advisories[e.AdvisoryID]
				if !adv.Matches(relRec.Version) {
					closedCount++
					closedScore += projectedLoss(dep.Criticality, adv, e.FixBy, delta)
					closedTodayW += s.exposureWeightOnDay(e, day)
				}
			}
			if closedCount == 0 {
				continue
			}

			var newlyOpened int
			var openedScore int64
			var openedTodayW int64
			for _, adv := range allPkgAdvs {
				if openAdvSet[adv.AdvisoryID] {
					continue
				}
				if adv.Matches(relRec.Version) {
					newlyOpened++
					newFixBy := day.AddInt64(slaDays(adv.Severity))
					openedScore += projectedLoss(dep.Criticality, adv, newFixBy, delta)
					w := int64(dep.Criticality) * int64(adv.Severity)
					if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(day) <= 0 {
						w *= 10
					}
					if day.Cmp(newFixBy) > 0 {
						w *= 5
					}
					openedTodayW += w
				}
			}

			ev := verEval{
				relRec:      relRec,
				netScore:    closedScore - openedScore,
				todayNetW:   closedTodayW - openedTodayW,
				newlyOpened: newlyOpened,
				closedCount: closedCount,
			}

			if !hasBest || isBetterVersion(ev, best) {
				best = ev
				hasBest = true
			}

			if dp.eco != EcoPlain {
				sk := sharedSlotKey{eco: dp.eco, pkg: dp.pkg, canon: relRec.Version.Canonical}
				bkt := sharedBuckets[sk]
				if bkt == nil {
					bkt = &sharedBucket{sk: sk, relRec: relRec}
					sharedBuckets[sk] = bkt
				}
				bkt.evals = append(bkt.evals, sharedDepEval{
					dp:          dp,
					netScore:    ev.netScore,
					todayNetW:   ev.todayNetW,
					newlyOpened: ev.newlyOpened,
					closedCount: ev.closedCount,
				})
			}
		}

		if hasBest {
			bestPerDP[dp] = best
			if dp.eco == EcoPlain {
				plainCands = append(plainCands, plainCand{dp: dp, best: best})
			}
		}
	}

	if len(bestPerDP) == 0 {
		return []Upgrade{}
	}

	sort.Slice(plainCands, func(i, j int) bool {
		if plainCands[i].dp.depID != plainCands[j].dp.depID {
			return plainCands[i].dp.depID < plainCands[j].dp.depID
		}
		return plainCands[i].dp.pkg < plainCands[j].dp.pkg
	})

	sharedList := make([]*sharedBucket, 0, len(sharedBuckets))
	for _, bkt := range sharedBuckets {
		sharedList = append(sharedList, bkt)
	}
	sort.Slice(sharedList, func(i, j int) bool {
		if sharedList[i].sk.eco != sharedList[j].sk.eco {
			return sharedList[i].sk.eco < sharedList[j].sk.eco
		}
		if sharedList[i].sk.pkg != sharedList[j].sk.pkg {
			return sharedList[i].sk.pkg < sharedList[j].sk.pkg
		}
		return sharedList[i].relRec.Version.Compare(sharedList[j].relRec.Version) > 0
	})

	takenDP := make(map[depPkgKey]bool)
	chosenShared := make(map[sharedSlotKey]bool)
	upgrades := make([]Upgrade, 0)
	slotsUsed := 0

	for slotsUsed < slots {
		bestFound := false
		bestIsShared := false
		bestScore := int64(0)
		bestTodayW := int64(0)
		bestClosed := 0
		bestKey := ""
		bestPlainIdx := -1
		bestSharedIdx := -1

		for i, pc := range plainCands {
			if takenDP[pc.dp] || pc.best.netScore <= 0 {
				continue
			}
			key := "1\x00" + pc.dp.depID + "\x00" + pc.dp.pkg
			if !bestFound ||
				pc.best.netScore > bestScore ||
				(pc.best.netScore == bestScore && pc.best.todayNetW > bestTodayW) ||
				(pc.best.netScore == bestScore && pc.best.todayNetW == bestTodayW && pc.best.closedCount > bestClosed) ||
				(pc.best.netScore == bestScore && pc.best.todayNetW == bestTodayW && pc.best.closedCount == bestClosed && key < bestKey) {
				bestFound = true
				bestIsShared = false
				bestScore = pc.best.netScore
				bestTodayW = pc.best.todayNetW
				bestClosed = pc.best.closedCount
				bestKey = key
				bestPlainIdx = i
			}
		}

		for i, bkt := range sharedList {
			if chosenShared[bkt.sk] {
				continue
			}
			var aggScore int64
			var aggTodayW int64
			var aggClosed int
			hasPos := false
			for _, ev := range bkt.evals {
				if takenDP[ev.dp] {
					continue
				}
				if ev.netScore > 0 {
					hasPos = true
					aggScore += ev.netScore
					aggTodayW += ev.todayNetW
					aggClosed += ev.closedCount
				} else if ev.netScore == 0 {
					aggTodayW += ev.todayNetW
					aggClosed += ev.closedCount
				}
			}
			if !hasPos || aggScore <= 0 {
				continue
			}
			key := "0\x00" + bkt.sk.eco + "\x00" + bkt.sk.pkg + "\x00" + bkt.relRec.Raw
			if !bestFound ||
				aggScore > bestScore ||
				(aggScore == bestScore && aggTodayW > bestTodayW) ||
				(aggScore == bestScore && aggTodayW == bestTodayW && aggClosed > bestClosed) ||
				(aggScore == bestScore && aggTodayW == bestTodayW && aggClosed == bestClosed && key < bestKey) {
				bestFound = true
				bestIsShared = true
				bestScore = aggScore
				bestTodayW = aggTodayW
				bestClosed = aggClosed
				bestKey = key
				bestSharedIdx = i
			}
		}

		if !bestFound {
			break
		}

		slotsUsed++
		if !bestIsShared {
			pc := plainCands[bestPlainIdx]
			takenDP[pc.dp] = true
			upgrades = append(upgrades, Upgrade{
				DeploymentID: pc.dp.depID,
				Ecosystem:    EcoPlain,
				Package:      pc.dp.pkg,
				Version:      pc.best.relRec.Raw,
			})
		} else {
			bkt := sharedList[bestSharedIdx]
			chosenShared[bkt.sk] = true
			for _, ev := range bkt.evals {
				if takenDP[ev.dp] || ev.netScore < 0 {
					continue
				}
				takenDP[ev.dp] = true
				upgrades = append(upgrades, Upgrade{
					DeploymentID: ev.dp.depID,
					Ecosystem:    ev.dp.eco,
					Package:      ev.dp.pkg,
					Version:      bkt.relRec.Raw,
				})
			}
		}
	}

	if slotsUsed < slots {
		for _, bkt := range sharedList {
			if !chosenShared[bkt.sk] {
				continue
			}
			for _, ev := range bkt.evals {
				if takenDP[ev.dp] || ev.netScore < 0 {
					continue
				}
				takenDP[ev.dp] = true
				upgrades = append(upgrades, Upgrade{
					DeploymentID: ev.dp.depID,
					Ecosystem:    ev.dp.eco,
					Package:      ev.dp.pkg,
					Version:      bkt.relRec.Raw,
				})
			}
		}

		type remCand struct {
			dp   depPkgKey
			best verEval
		}
		var rem []remCand
		for dp, ev := range bestPerDP {
			if !takenDP[dp] {
				rem = append(rem, remCand{dp: dp, best: ev})
			}
		}
		sort.Slice(rem, func(i, j int) bool {
			if rem[i].best.netScore != rem[j].best.netScore {
				return rem[i].best.netScore > rem[j].best.netScore
			}
			if rem[i].best.todayNetW != rem[j].best.todayNetW {
				return rem[i].best.todayNetW > rem[j].best.todayNetW
			}
			if rem[i].dp.depID != rem[j].dp.depID {
				return rem[i].dp.depID < rem[j].dp.depID
			}
			if rem[i].dp.eco != rem[j].dp.eco {
				return rem[i].dp.eco < rem[j].dp.eco
			}
			return rem[i].dp.pkg < rem[j].dp.pkg
		})

		for _, rc := range rem {
			if slotsUsed >= slots {
				break
			}
			if takenDP[rc.dp] {
				continue
			}
			if rc.dp.eco != EcoPlain {
				sk := sharedSlotKey{eco: rc.dp.eco, pkg: rc.dp.pkg, canon: rc.best.relRec.Version.Canonical}
				if chosenShared[sk] {
					continue
				}
				chosenShared[sk] = true
			}
			slotsUsed++
			takenDP[rc.dp] = true
			upgrades = append(upgrades, Upgrade{
				DeploymentID: rc.dp.depID,
				Ecosystem:    rc.dp.eco,
				Package:      rc.dp.pkg,
				Version:      rc.best.relRec.Raw,
			})
			if rc.dp.eco != EcoPlain && rc.best.netScore >= 0 {
				sk := sharedSlotKey{eco: rc.dp.eco, pkg: rc.dp.pkg, canon: rc.best.relRec.Version.Canonical}
				if bkt := sharedBuckets[sk]; bkt != nil {
					for _, ev := range bkt.evals {
						if takenDP[ev.dp] || ev.netScore < 0 {
							continue
						}
						takenDP[ev.dp] = true
						upgrades = append(upgrades, Upgrade{
							DeploymentID: ev.dp.depID,
							Ecosystem:    ev.dp.eco,
							Package:      ev.dp.pkg,
							Version:      bkt.relRec.Raw,
						})
					}
				}
			}
		}

		if slotsUsed < slots {
			for _, rc := range rem {
				if takenDP[rc.dp] {
					continue
				}
				takenDP[rc.dp] = true
				upgrades = append(upgrades, Upgrade{
					DeploymentID: rc.dp.depID,
					Ecosystem:    rc.dp.eco,
					Package:      rc.dp.pkg,
					Version:      rc.best.relRec.Raw,
				})
			}
		}
	}

	sort.Slice(upgrades, func(i, j int) bool {
		if upgrades[i].DeploymentID != upgrades[j].DeploymentID {
			return upgrades[i].DeploymentID < upgrades[j].DeploymentID
		}
		if upgrades[i].Ecosystem != upgrades[j].Ecosystem {
			return upgrades[i].Ecosystem < upgrades[j].Ecosystem
		}
		return upgrades[i].Package < upgrades[j].Package
	})
	return upgrades
}

// computeStage1Plan reproduces the exact accepted Stage 1 (rev 0198065) deterministic planner
// so Stage 3 POST /_test/import strictly verifies imported Stage 1 plan_created events.
func (s *State) computeStage1Plan(day Day, slots int) []Stage1Upgrade {
	if slots == 0 {
		return []Stage1Upgrade{}
	}
	dow := day.Mod7()

	type s1Key struct {
		depID string
		pkg   string
	}

	inWindowCache := make(map[string]bool, len(s.Deployments))
	deltaCache := make(map[string]int64, len(s.Deployments))
	openByDP := make(map[s1Key][]*Exposure)

	for _, exp := range s.Exposures {
		inWin, checked := inWindowCache[exp.DeploymentID]
		if !checked {
			dep := s.Deployments[exp.DeploymentID]
			var winSet [7]bool
			for _, w := range dep.Windows {
				winSet[w] = true
			}
			inWin = winSet[dow]
			inWindowCache[exp.DeploymentID] = inWin
			if inWin {
				delta := int64(7)
				for k := int64(1); k <= 7; k++ {
					if winSet[(dow+int(k))%7] {
						delta = k
						break
					}
				}
				deltaCache[exp.DeploymentID] = delta
			}
		}
		if !inWin {
			continue
		}
		k := s1Key{depID: exp.DeploymentID, pkg: exp.Package}
		openByDP[k] = append(openByDP[k], exp)
	}

	if len(openByDP) == 0 {
		return []Stage1Upgrade{}
	}

	projectedLoss := func(crit int, adv *Advisory, fixBy Day, delta int64) int64 {
		var expMult int64
		if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(day) <= 0 {
			expMult = 10000
		} else {
			expMult = int64(1000 + 3*adv.Likelihood)
		}
		base := int64(crit) * int64(adv.Severity) * expMult
		var total int64
		for k := int64(0); k < delta; k++ {
			t := day.AddInt64(k)
			if t.Cmp(fixBy) > 0 {
				total += base * 5
			} else {
				total += base
			}
		}
		return total
	}

	type dpCandidate struct {
		depID     string
		pkg       string
		targetVer string
		netScore  int64
		todayNetW int64
	}

	candidates := make([]dpCandidate, 0, len(openByDP))

	for dp, openExps := range openByDP {
		dep := s.Deployments[dp.depID]
		pk := PkgKey{Ecosystem: EcoPlain, Package: dp.pkg}
		curVer, installed := dep.Packages[pk]
		if !installed {
			continue
		}
		relList := s.ReleaseList[pk]
		if len(relList) == 0 {
			continue
		}

		openAdvSet := make(map[string]bool, len(openExps))
		for _, e := range openExps {
			openAdvSet[e.AdvisoryID] = true
		}

		allPkgAdvs := s.AdvisoriesByPkg[pk]
		delta := deltaCache[dp.depID]

		hasBest := false
		var best verEval

		for _, relRec := range relList {
			if relRec.Version.Compare(curVer) <= 0 {
				continue
			}

			var closedCount int
			var closedScore int64
			var closedTodayW int64
			for _, e := range openExps {
				adv := s.Advisories[e.AdvisoryID]
				if !adv.Matches(relRec.Version) {
					closedCount++
					closedScore += projectedLoss(dep.Criticality, adv, e.FixBy, delta)
					closedTodayW += s.exposureWeightOnDay(e, day)
				}
			}
			if closedCount == 0 {
				continue
			}

			var newlyOpened int
			var openedScore int64
			var openedTodayW int64
			for _, adv := range allPkgAdvs {
				if openAdvSet[adv.AdvisoryID] {
					continue
				}
				if adv.Matches(relRec.Version) {
					newlyOpened++
					newFixBy := day.AddInt64(slaDays(adv.Severity))
					openedScore += projectedLoss(dep.Criticality, adv, newFixBy, delta)
					w := int64(dep.Criticality) * int64(adv.Severity)
					if adv.ExploitedDay != nil && adv.ExploitedDay.Cmp(day) <= 0 {
						w *= 10
					}
					if day.Cmp(newFixBy) > 0 {
						w *= 5
					}
					openedTodayW += w
				}
			}

			ev := verEval{
				relRec:      relRec,
				netScore:    closedScore - openedScore,
				todayNetW:   closedTodayW - openedTodayW,
				newlyOpened: newlyOpened,
				closedCount: closedCount,
			}

			if !hasBest || isBetterVersion(ev, best) {
				best = ev
				hasBest = true
			}
		}

		if hasBest {
			candidates = append(candidates, dpCandidate{
				depID:     dp.depID,
				pkg:       dp.pkg,
				targetVer: best.relRec.Raw,
				netScore:  best.netScore,
				todayNetW: best.todayNetW,
			})
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].netScore != candidates[j].netScore {
			return candidates[i].netScore > candidates[j].netScore
		}
		if candidates[i].todayNetW != candidates[j].todayNetW {
			return candidates[i].todayNetW > candidates[j].todayNetW
		}
		if candidates[i].depID != candidates[j].depID {
			return candidates[i].depID < candidates[j].depID
		}
		return candidates[i].pkg < candidates[j].pkg
	})

	n := slots
	if len(candidates) < n {
		n = len(candidates)
	}
	upgrades := make([]Stage1Upgrade, 0, n)
	for i := 0; i < n; i++ {
		upgrades = append(upgrades, Stage1Upgrade{
			DeploymentID: candidates[i].depID,
			Package:      candidates[i].pkg,
			Version:      candidates[i].targetVer,
		})
	}
	return upgrades
}
