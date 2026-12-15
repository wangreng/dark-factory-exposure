package main

import (
	"sort"
)

// computePlan implements the Stage 2 starting policy for Item #3
// (upgraded to the optimized shared-slot greedy policy in Item #4).
func (s *State) computePlan(day Day, slots int) []Upgrade {
	if slots == 0 {
		return []Upgrade{}
	}
	dow := day.Mod7()

	type expCand struct {
		exp    *Exposure
		weight int64
	}

	var cands []expCand
	for _, exp := range s.Exposures {
		dep := s.Deployments[exp.DeploymentID]
		if dep.IsFrozenOn(day) {
			continue
		}
		inWin := false
		for _, w := range dep.Windows {
			if w == dow {
				inWin = true
				break
			}
		}
		if !inWin {
			continue
		}
		cands = append(cands, expCand{
			exp:    exp,
			weight: s.exposureWeightOnDay(exp, day),
		})
	}

	sort.Slice(cands, func(i, j int) bool {
		if cands[i].weight != cands[j].weight {
			return cands[i].weight > cands[j].weight
		}
		if cands[i].exp.DeploymentID != cands[j].exp.DeploymentID {
			return cands[i].exp.DeploymentID < cands[j].exp.DeploymentID
		}
		return cands[i].exp.AdvisoryID < cands[j].exp.AdvisoryID
	})

	upgrades := make([]Upgrade, 0)
	seenDP := make(map[depPkgKey]bool)
	sharedSlots := make(map[sharedSlotKey]bool)
	slotsUsed := 0

	for _, c := range cands {
		exp := c.exp
		dp := depPkgKey{depID: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}
		if seenDP[dp] {
			continue
		}
		dep := s.Deployments[exp.DeploymentID]
		pk := PkgKey{Ecosystem: exp.Ecosystem, Package: exp.Package}
		curVer, ok := dep.Packages[pk]
		if !ok {
			continue
		}
		adv := s.Advisories[exp.AdvisoryID]
		for _, relRec := range s.ReleaseList[pk] {
			if relRec.Yanked || relRec.Version.Compare(curVer) <= 0 || adv.Matches(relRec.Version) {
				continue
			}
			// Check if adding this upgrade stays within slots budget.
			extraSlot := 1
			sk := sharedSlotKey{eco: exp.Ecosystem, pkg: exp.Package, canon: relRec.Version.Canonical}
			if exp.Ecosystem != EcoPlain && sharedSlots[sk] {
				extraSlot = 0
			}
			if slotsUsed+extraSlot > slots {
				continue
			}
			seenDP[dp] = true
			if extraSlot == 1 {
				slotsUsed++
				if exp.Ecosystem != EcoPlain {
					sharedSlots[sk] = true
				}
			}
			upgrades = append(upgrades, Upgrade{
				DeploymentID: exp.DeploymentID,
				Ecosystem:    exp.Ecosystem,
				Package:      exp.Package,
				Version:      relRec.Raw,
			})
			break
		}
	}
	return upgrades
}
