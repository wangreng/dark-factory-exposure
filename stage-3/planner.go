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

	// Exact multi-day projected scaled loss over t in [day, day+delta-1] (scale 1000).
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
		openAdvSet := make(map[string]bool, len(openExps))
		delta := deltaCache[dep.DeploymentID]

		var closedCount int
		var closedScore int64
		var closedTodayW int64
		for _, e := range openExps {
			openAdvSet[e.AdvisoryID] = true
			adv := s.Advisories[e.AdvisoryID]
			if !adv.Matches(relRec.Version) {
				closedCount++
				closedScore += projectedLoss(dep.Criticality, adv, e.FixBy, delta)
				closedTodayW += s.exposureWeightOnDay(e, day)
			}
		}

		pk := PkgKey{Ecosystem: eco, Package: pkg}
		var newlyOpened int
		var openedScore int64
		var openedTodayW int64
		for _, adv := range s.AdvisoriesByPkg[pk] {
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

	// Exact backtracking + MRV solver: finds the best valid coordinated set S (disjoint from existing U_d)
	// containing seedPkg -> seedRel with marginal slot cost <= maxExtraSlots.
	// Also reports whether any branch was pruned solely due to maxExtraSlots (budgetPruned).
	findCoordinatedSet := func(info *depEcoInfo, seedPkg string, seedRel *ReleaseRecord, maxExtraSlots int) (*coordSolution, bool, bool) {
		existing := plannedByDepEco[depEcoKey{depID: info.depID, eco: info.eco}]

		marginalCost := func(p string, r *ReleaseRecord) int {
			if info.eco == EcoPlain {
				return 1
			}
			if paidSlots[sharedSlotKey{eco: info.eco, pkg: p, canon: r.Version.Canonical}] {
				return 0
			}
			return 1
		}

		seedCost := marginalCost(seedPkg, seedRel)
		if seedCost > maxExtraSlots {
			return nil, false, true
		}

		// Quick pre-check: if seedRel requires a package not installed on dep, impossible.
		for _, req := range seedRel.Requires {
			if info.installed[req.Package] == nil {
				return nil, false, false
			}
		}

		// Precompute eligible newer non-yanked releases for each un-upgraded installed package in (dep, eco).
		candCache := make(map[string][]*ReleaseRecord)
		getAllNewer := func(p string) []*ReleaseRecord {
			if list, ok := candCache[p]; ok {
				return list
			}
			pk := PkgKey{Ecosystem: info.eco, Package: p}
			curVer := info.dep.Packages[pk]
			var out []*ReleaseRecord
			for _, rr := range s.ReleaseList[pk] {
				if !rr.Yanked && rr.Version.Compare(curVer) > 0 {
					out = append(out, rr)
				}
			}
			candCache[p] = out
			return out
		}

		curS := map[string]*ReleaseRecord{seedPkg: seedRel}
		var bestSol *coordSolution
		budgetPruned := false
		nodes := 0
		const maxNodes = 25000

		isFixed := func(p string) (*ReleaseRecord, bool) {
			if r, ok := curS[p]; ok {
				return r, true
			}
			if existing != nil {
				if r, ok := existing[p]; ok {
					return r, true
				}
			}
			return nil, false
		}

		var dfs func(costSoFar int)
		dfs = func(costSoFar int) {
			if nodes >= maxNodes {
				return
			}
			nodes++

			// Identify all Rule 3 violations under M = existing ∪ curS.
			violated := make(map[string]bool)

			// 1. Check outgoing requirements of every package in curS (and existing).
			checkOutgoing := func(p string, r *ReleaseRecord) bool {
				for _, req := range r.Requires {
					if info.installed[req.Package] == nil {
						return false // missing required package -> impossible
					}
					if tr, fixed := isFixed(req.Package); fixed {
						if !req.Range.Contains(tr.Version) {
							return false // conflicts with already-fixed package
						}
					} else {
						curT := info.installed[req.Package]
						if !req.Range.Contains(curT.Version) {
							violated[req.Package] = true
						}
					}
				}
				return true
			}

			for p, r := range curS {
				if !checkOutgoing(p, r) {
					return
				}
			}
			for p, r := range existing {
				if !checkOutgoing(p, r) {
					return
				}
			}

			// 2. Check incoming requirements from un-upgraded packages onto any package in M.
			for p, curR := range info.installed {
				if _, fixed := isFixed(p); fixed {
					continue
				}
				if curR == nil {
					continue
				}
				for _, req := range curR.Requires {
					if tr, fixed := isFixed(req.Package); fixed {
						if !req.Range.Contains(tr.Version) {
							violated[p] = true
							break
						}
					}
				}
			}

			// Solution found when zero violations remain!
			if len(violated) == 0 {
				var totScore, totTodayW int64
				var totClosed int
				upsCopy := make(map[string]*ReleaseRecord, len(curS))
				for p, r := range curS {
					upsCopy[p] = r
					ev := evalUpgrade(info.dep, info.eco, p, r)
					totScore += ev.netScore
					totTodayW += ev.todayNetW
					totClosed += ev.closedCount
				}
				sol := &coordSolution{
					depID:       info.depID,
					eco:         info.eco,
					upgrades:    upsCopy,
					cost:        costSoFar,
					netScore:    totScore,
					todayNetW:   totTodayW,
					closedCount: totClosed,
					key:         makeSolKey(info.depID, info.eco, upsCopy),
				}
				if bestSol == nil ||
					sol.netScore > bestSol.netScore ||
					(sol.netScore == bestSol.netScore && sol.cost < bestSol.cost) ||
					(sol.netScore == bestSol.netScore && sol.cost == bestSol.cost && len(sol.upgrades) < len(bestSol.upgrades)) ||
					(sol.netScore == bestSol.netScore && sol.cost == bestSol.cost && len(sol.upgrades) == len(bestSol.upgrades) && sol.key < bestSol.key) {
					bestSol = sol
				}
				return
			}

			// Lower-bound slot pruning.
			remBudget := maxExtraSlots - costSoFar
			if info.eco == EcoPlain && len(violated) > remBudget {
				budgetPruned = true
				return
			}

			// Compute valid candidates for each violated package and pick MRV variable.
			var chosenVar string
			var chosenCands []*ReleaseRecord
			minExtraNeeded := 0

			vList := make([]string, 0, len(violated))
			for p := range violated {
				vList = append(vList, p)
			}
			sort.Strings(vList)

			for _, vp := range vList {
				allNewer := getAllNewer(vp)
				var valid []*ReleaseRecord
				hasZeroCost := false
				for _, cand := range allNewer {
					mc := marginalCost(vp, cand)
					// Local consistency check against M first so we accurately distinguish budget vs structural dead-ends.
					ok := true
					// (a) cand's outgoing requirements: must be installed, and if fixed in M must hold.
					for _, req := range cand.Requires {
						if info.installed[req.Package] == nil {
							ok = false
							break
						}
						if tr, fixed := isFixed(req.Package); fixed && !req.Range.Contains(tr.Version) {
							ok = false
							break
						}
					}
					if !ok {
						continue
					}
					// (b) M's outgoing requirements onto vp must hold for cand.
					for _, r := range curS {
						for _, req := range r.Requires {
							if req.Package == vp && !req.Range.Contains(cand.Version) {
								ok = false
								break
							}
						}
						if !ok {
							break
						}
					}
					if !ok {
						continue
					}
					for _, r := range existing {
						for _, req := range r.Requires {
							if req.Package == vp && !req.Range.Contains(cand.Version) {
								ok = false
								break
							}
						}
						if !ok {
							break
						}
					}
					if !ok {
						continue
					}
					if mc > remBudget {
						budgetPruned = true
						continue
					}
					valid = append(valid, cand)
					if mc == 0 {
						hasZeroCost = true
					}
				}
				if len(valid) == 0 {
					return // dead end!
				}
				if !hasZeroCost {
					minExtraNeeded++
					if minExtraNeeded > remBudget {
						budgetPruned = true
						return // cannot satisfy all violated packages within budget
					}
				}
				if chosenVar == "" || len(valid) < len(chosenCands) {
					chosenVar = vp
					chosenCands = valid
				}
			}

			// Order values for chosenVar: 0-cost shared slots first, then highest netScore, fewest newlyOpened, newest version.
			sort.Slice(chosenCands, func(i, j int) bool {
				ci := marginalCost(chosenVar, chosenCands[i])
				cj := marginalCost(chosenVar, chosenCands[j])
				if ci != cj {
					return ci < cj
				}
				ei := evalUpgrade(info.dep, info.eco, chosenVar, chosenCands[i])
				ej := evalUpgrade(info.dep, info.eco, chosenVar, chosenCands[j])
				return isBetterVersion(ei, ej)
			})

			for _, cand := range chosenCands {
				mc := marginalCost(chosenVar, cand)
				curS[chosenVar] = cand
				dfs(costSoFar + mc)
				delete(curS, chosenVar)
				if bestSol != nil && nodes >= maxNodes {
					return
				}
			}
		}

		dfs(seedCost)
		if bestSol == nil {
			return nil, false, budgetPruned
		}
		return bestSol, true, budgetPruned
	}

	// Iterative deepening wrapper: finds minimal-slot coordinated set for (info, seedPkg, seedRel) up to maxExtraSlots.
	// Clamps maxExtraSlots to remaining un-upgraded packages in (dep, eco) and stops early if no branch was budget-pruned.
	// When wantPositive is true, continues to higher slot limits if a found solution has netScore <= 0 and deeper branches were budget-pruned.
	findMinSlotCoordinated := func(info *depEcoInfo, seedPkg string, seedRel *ReleaseRecord, maxExtraSlots int, wantPositive bool) (*coordSolution, bool) {
		existing := plannedByDepEco[depEcoKey{depID: info.depID, eco: info.eco}]
		capSlots := len(info.installed) - len(existing)
		if capSlots < 0 {
			capSlots = 0
		}
		if maxExtraSlots > capSlots {
			maxExtraSlots = capSlots
		}
		var fallback *coordSolution
		for lim := 0; lim <= maxExtraSlots; lim++ {
			sol, ok, pruned := findCoordinatedSet(info, seedPkg, seedRel, lim)
			if ok {
				if !wantPositive || sol.netScore > 0 {
					return sol, true
				}
				if fallback == nil || sol.netScore > fallback.netScore {
					fallback = sol
				}
			}
			if !pruned {
				break
			}
		}
		if fallback != nil {
			return fallback, true
		}
		return nil, false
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
					sol, ok, _ := findCoordinatedSet(info, pkg, relRec, 0)
					if !ok || sol.netScore <= 0 {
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

		for _, info := range depEcoList {
			for _, pkg := range info.openPkgs {
				dp := depPkgKey{depID: info.depID, eco: info.eco, pkg: pkg}
				if takenDP[dp] {
					continue
				}
				pk := PkgKey{Ecosystem: info.eco, Package: pkg}
				curVer := info.dep.Packages[pk]

				var bestStandaloneSol *coordSolution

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
						// Needs companion upgrades: solve exact minimal-slot coordinated set within remSlots!
						sol, ok := findMinSlotCoordinated(info, pkg, relRec, remSlots, true)
						if ok && sol.cost > 0 {
							if info.eco != EcoPlain && sol.netScore >= 0 {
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

		for _, info := range depEcoList {
			for _, pkg := range info.openPkgs {
				dp := depPkgKey{depID: info.depID, eco: info.eco, pkg: pkg}
				if takenDP[dp] {
					continue
				}
				pk := PkgKey{Ecosystem: info.eco, Package: pkg}
				curVer := info.dep.Packages[pk]
				for _, relRec := range s.ReleaseList[pk] {
					if relRec.Yanked || relRec.Version.Compare(curVer) <= 0 {
						continue
					}
					ev := evalUpgrade(info.dep, info.eco, pkg, relRec)
					if ev.closedCount == 0 {
						continue
					}
					sol, ok := findMinSlotCoordinated(info, pkg, relRec, remSlots, false)
					if !ok {
						continue
					}
					if sol.cost == 0 {
						if bestZeroSlot == nil ||
							sol.netScore > bestZeroSlot.netScore ||
							(sol.netScore == bestZeroSlot.netScore && len(sol.upgrades) < len(bestZeroSlot.upgrades)) ||
							(sol.netScore == bestZeroSlot.netScore && len(sol.upgrades) == len(bestZeroSlot.upgrades) && sol.key < bestZeroSlot.key) {
							bestZeroSlot = sol
						}
					} else {
						if bestNewSlot == nil ||
							sol.netScore > bestNewSlot.netScore ||
							(sol.netScore == bestNewSlot.netScore && sol.cost < bestNewSlot.cost) ||
							(sol.netScore == bestNewSlot.netScore && sol.cost == bestNewSlot.cost && len(sol.upgrades) < len(bestNewSlot.upgrades)) ||
							(sol.netScore == bestNewSlot.netScore && sol.cost == bestNewSlot.cost && len(sol.upgrades) == len(bestNewSlot.upgrades) && sol.key < bestNewSlot.key) {
							bestNewSlot = sol
						}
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
