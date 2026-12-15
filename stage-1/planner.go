package main

import (
	"sort"
)

// computePlan implements the optimized Stage 1 patch planning policy (§2.5 of brief)
// while strictly satisfying §1 rules 3 & 4.
func (s *State) computePlan(day Day, slots int) []Upgrade {
	if slots == 0 {
		return []Upgrade{}
	}
	dow := day.Mod7()

	type depPkgKey struct {
		depID string
		pkg   string
	}

	// Group open exposures by (deployment_id, package) for deployments whose window includes day.
	inWindowCache := make(map[string]bool, len(s.Deployments))
	deltaCache := make(map[string]int64, len(s.Deployments))
	openByDP := make(map[depPkgKey][]*Exposure)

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
		k := depPkgKey{depID: exp.DeploymentID, pkg: exp.Package}
		openByDP[k] = append(openByDP[k], exp)
	}

	if len(openByDP) == 0 {
		return []Upgrade{}
	}

	type dpCandidate struct {
		depID     string
		pkg       string
		targetVer Version
		netScore  int64
		todayNetW int64
	}

	// Helper: projected scaled score over t in [day, day+delta-1].
	// Scale factor is 1000:
	//   expMult = 10000 if exploited else (1000 + 3*likelihood)
	//   overdueMult = 5 if t > fixBy else 1
	//   daily = criticality * severity * expMult * overdueMult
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

	candidates := make([]dpCandidate, 0, len(openByDP))

	for dp, openExps := range openByDP {
		dep := s.Deployments[dp.depID]
		curVer, installed := dep.Packages[dp.pkg]
		if !installed {
			continue
		}
		relVersions := s.ReleaseVersions[dp.pkg]
		if len(relVersions) == 0 {
			continue
		}

		// Map currently open advisory IDs on (dep, pkg) so we can detect newly opened advisories.
		openAdvSet := make(map[string]bool, len(openExps))
		for _, e := range openExps {
			openAdvSet[e.AdvisoryID] = true
		}

		allPkgAdvs := s.AdvisoriesByPkg[dp.pkg]
		delta := deltaCache[dp.depID]

		hasBest := false
		var best verEval

		for _, v := range relVersions {
			if v.Compare(curVer) <= 0 {
				continue
			}

			var closedCount int
			var closedScore int64
			var closedTodayW int64
			for _, e := range openExps {
				adv := s.Advisories[e.AdvisoryID]
				if !adv.Matches(v) {
					closedCount++
					closedScore += projectedLoss(dep.Criticality, adv, e.FixBy, delta)
					closedTodayW += s.exposureWeightOnDay(e, day)
				}
			}
			// Rule 4: candidate upgrade must close at least one open exposure.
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
				if adv.Matches(v) {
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
				ver:         v,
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
				targetVer: best.ver,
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
	upgrades := make([]Upgrade, 0, n)
	for i := 0; i < n; i++ {
		upgrades = append(upgrades, Upgrade{
			DeploymentID: candidates[i].depID,
			Package:      candidates[i].pkg,
			Version:      candidates[i].targetVer.String(),
		})
	}
	return upgrades
}

type verEval struct {
	ver         Version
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
	return a.ver.Compare(b.ver) > 0
}
