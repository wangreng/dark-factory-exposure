package main

import (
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

// computePlan delegates to computeStage2Plan for Item #5; upgraded to the Stage 3
// dependency-aware coordinated planner in Item #6.
func (s *State) computePlan(day Day, slots int) []Upgrade {
	return s.computeStage2Plan(day, slots)
}

// computeStage2Plan reproduces the exact accepted Stage 2 (rev 14251f6) shared-slot planner
// so Stage 3 POST /_test/import strictly verifies imported Stage 2 plan_created events.
func (s *State) computeStage2Plan(day Day, slots int) []Upgrade {
	if slots == 0 {
		return []Upgrade{}
	}
	dow := day.Mod7()

	// 1. Identify eligible deployments (in window today AND not frozen today) and compute freeze-aware delta (1..30).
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

	// Helper: exact projected scaled loss over t in [day, day+delta-1] (scale 1000).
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

	// Best fallback option per (dep, eco, pkg) for rule 4 fallback if needed.
	bestPerDP := make(map[depPkgKey]verEval, len(openByDP))
	var plainCands []plainCand
	sharedBuckets := make(map[sharedSlotKey]*sharedBucket)

	// 2. Evaluate all allowed non-yanked upgrades closing >= 1 open exposure.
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

	// Sort plainCands deterministically for stable tie-breaking.
	sort.Slice(plainCands, func(i, j int) bool {
		if plainCands[i].dp.depID != plainCands[j].dp.depID {
			return plainCands[i].dp.depID < plainCands[j].dp.depID
		}
		return plainCands[i].dp.pkg < plainCands[j].dp.pkg
	})

	// Materialize shared buckets in deterministic order.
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

	// 3. Phase 1: Iteratively pick highest positive-score slot action (plain single or non-plain shared slot).
	for slotsUsed < slots {
		bestFound := false
		bestIsShared := false
		bestScore := int64(0)
		bestTodayW := int64(0)
		bestClosed := 0
		bestKey := ""
		bestPlainIdx := -1
		bestSharedIdx := -1

		// Evaluate plain candidates.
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

		// Evaluate shared-slot candidates (wren/heron/crane).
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

	// 4. Phase 2 (§1 Rule 4 fallback): fill remaining slots if any exposure-closing upgrade remains (netScore <= 0).
	if slotsUsed < slots {
		// First attach any untaken non-negative upgrades to already-chosen shared slots (0 extra slots).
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

		// Collect remaining untaken (dep, eco, pkg) pairs ordered by best score DESC.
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

		// Pass A: spend remaining slots on untaken candidates that require a NEW slot (extraSlot == 1),
		// choosing highest netScore first so we reach slotsUsed == slots with minimal negative impact.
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
					continue // costs 0 slots; defer to Pass B so new-slot candidates fill the slot budget first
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
			// If non-plain and score >= 0, bundle any other untaken score >= 0 deployments sharing this slot for free.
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

		// Pass B: if distinct slotsUsed is STILL < slots, cover remaining untaken exposure-closing
		// deployments whose best version shares an already-chosen slot (0 extra slots) so Rule 4 holds.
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
// so Stage 2 POST /_test/import strictly verifies imported Stage 1 plan_created events.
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
