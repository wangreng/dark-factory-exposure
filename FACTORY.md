# FACTORY.md

A small, general-purpose software factory in Band Desktop: three LLM seats with separate ownership, one non-LLM clock, and a rule that every unit of work moves through the room as an attached file. This document is meant to be enough to stand it up again on a different problem.

## 1. The seats

| Seat | Harness | Model | Effort | Owns | Never does |
|---|---|---|---|---|---|
| **Lead** | Antigravity | `gemini-4-neon` | high | Scope, the brief per stage, `design.md` for UI stages, splitting work into board items, deciding escalations, the final wrap-up | Writes product code, final-accepts work or closes a stage (it may post a *provisional* verdict as stand-in, §6) |
| **Builder** | Antigravity | `gemini-4-neon` | high | Everything that touches the machine: code, build files, tests, commits, one revision per handoff | Sets scope, declares anything done |
| **Reviewer** | Codex | `gpt-6.1-terra` | high | The verdict on every handoff, its own edge-case probes, the rejection count, declaring a stage done | Changes code or commits |
| **Rooster** | script (`factory/rooster/rooster.py`) | none | none | Fixed-format timing signals; auto-restart of a crashed seat runtime | Reads files, judges, assigns, gives instructions |

The role split is modeled on a production multi-agent app team (a product seat, a developer seat and a release/QA seat that handle rejections). The Reviewer's rejection loop — read the reasons, give the smallest fix, hand back to the owner, resubmit — comes from an app-store submission agent. The Builder's "read-only diagnosis → plan → execute" order comes from an IT-support agent.

**Why two model families.** The Builder and the Reviewer run on different vendors on purpose. A reviewer that shares the builder's model tends to share its blind spots; here the Reviewer found six real defects the Builder's own tests had passed (§5).

**Why a script, not a fourth agent, for liveness.** Every seat in Band is event-driven: if no message arrives, nobody wakes up. A watchdog that is itself an LLM can fail the same way the seats do (quota, safety filter, crash). Rooster is ~180 lines of deterministic Python with its own Band identity; it can only post the formats listed in `mandates/rooster.md` and contains no free text, so it carries no direction and no judgment.

## 2. How work flows

1. **Dispatch (human, once).** One message to the Lead: the result-repository path and the four stage specs, with the rule "copy the previous stage folder forward and extend it".
2. **Brief.** For each stage the Lead reads the spec and the previous accepted code, writes `brief-stage-N.md` (goal, explicit decisions, out-of-scope list, acceptance criteria the Reviewer can tick one by one), and for UI stages `design.md` with exact values (colors, type scale, spacing, every state including empty/loading/error/success/narrow). It splits the stage into independent board items (`band work assign`).
3. **Build.** The Builder claims an item (`band work take`), works from a copy of the last accepted folder, runs the tests and the stage check, commits one revision, then hands off: `handoff-<item>.md` attached with `band artifact add` → `band send --artifact`, mentioning @reviewer and @lead, plus a board comment. Independent items run in parallel: the Builder takes the next item while the Reviewer reviews the last.
4. **Review.** The Reviewer notes the revision first, runs the named check itself, then goes through the spec line by line and builds inputs the shipped tests do not cover (empty, duplicate, out-of-order, concurrent, after restart, boundary values). Accepted → board item completed. Rejected → a file with the raw output, the smallest fix per blocker and the count ("rejection 1 of 3"). The third rejection goes to the Lead instead of back to the Builder.
5. **Close.** When every item in a stage is accepted, the Reviewer runs the full stage check on the final revision and posts `stage-N-done.md` with a risk list. Only that message closes a stage. The Lead then opens the next one. After stage 4 the Lead posts `wrap-up.md` quoting the Reviewer's last stage-done message.

**Rules that hold the loop together** (all in the mandates):

- *A handoff is a file.* A path, link or pasted text in chat does not count as delivered; the receiver will not start. This makes every brief, handoff and verdict a durable artifact in the room log.
- *Pull, don't wait.* Each seat's working loop starts with `band inbox`, the board, `git log` and `band artifact files`, and ends with `band inbox --wait --timeout 600`, so a seat wakes itself every 10 minutes even if nobody mentions it.
- *State comes from the record, not memory.* After any restart a seat rebuilds where things stand from the board, Git and the artifacts.
- *Before you drop out, hand over.* A seat that sees a usage limit or repeated failures first posts `status-<seat>.md` so someone else can continue.
- *Append-only history.* Nobody edits a message, a board item or an accepted stage folder; corrections are added.
- *One check at a time* across the team, so a running check never competes with another one for the machine.

## 3. Setup

What we ran on, and what another team needs:

1. **Machine.** One Linux VM (Instabox, 4 vCPU / 8 GiB, Docker preinstalled) running Band Desktop 0.6.3 under its remote desktop. Everything — seats, Docker builds, harness runs — on this one machine.
2. **Seats.** In Band Desktop create three local agents named `Lead`, `Builder`, `Reviewer` (handles `@<owner>/lead` etc.). Give each its own working folder (`band-work/seats/<seat>/`) and put its mandate there as the harness's instruction file (`AGENTS.md`, and `GEMINI.md` for Antigravity). Log in the harnesses: Codex with a ChatGPT account, Antigravity with a Google AI Pro account. Give every seat the absolute path of the result repository.
3. **Rooster.** Create a fourth Band identity `rooster`. Install `factory/rooster/rooster.service` as a systemd unit, set `ROOSTER_ROOM` to the room id, and start it. Tunables: `ROOSTER_STALL_MIN` (20), `ROOSTER_TICK_S` (60).
4. **Room.** Create one room, add all four participants, verify each seat replies to an `@handle`.
5. **Dispatch.** Post one message to the Lead with the repository path and the specs. Then leave it alone.

Everything in the mandates is problem-agnostic: they name roles, commands and evidence formats, never a track, endpoint or field. To point the factory at a different problem, change only the dispatch message.

## 4. Measured time and cost (the submitted run)

| Stage | Brief posted → stage done (UTC) | Duration | Items | Rejections |
|---|---|---|---|---|
| 1 | 11:35:56 → 12:00:01 | 24 min | 2 | 3 |
| 2 | 12:03:55 → 12:22:31 | 19 min | 2 | 2 |
| 3 | 12:30:24 → 13:40:27 | 70 min (≈33 min lost to the incident in §6) | 2 | 1 |
| 4 | 13:45:17 → 14:04:30 | 19 min | 2 | 0 |
| **Total** | first → last seat message 11:35:56 → 14:05:09 | **2 h 29 min** | 8 | 6 |

Room volume: 3,864 events. Per seat, as an **activity proxy only (event counts, not token cost)**:

| Seat | All room events | Tool calls | Text messages |
|---|---|---|---|
| Builder | 1,673 | 429 | 17 |
| Reviewer | 1,145 | 490 | 19 |
| Lead | 1,043 | 205 | 10 |
| Rooster | 2 | 0 | 2 |
| Human (dispatch) | 1 | 0 | 1 |

**Model spend.**

- **Reviewer (Codex, `gpt-6.1-terra`)** — from `usage.json`: 452,201 input tokens, 55,165,707 cache-read tokens, 66,377 output tokens, one session. The very high cache-read share comes from the Reviewer re-reading the long brief and room context on every wake.
- **Lead and Builder (Antigravity, `gemini-4-neon`)** — `harness usage` cannot read Antigravity logs, and Antigravity does not expose per-session token counts on a consumer plan. Both ran on a Google AI Pro subscription. The quota barely moved over a full afternoon of practice runs, and the submitted run hit no Antigravity limit.
- **Billing.** No per-token API billing: Codex runs on a ChatGPT subscription, Antigravity on Google AI Pro. The marginal cost of this run is the VM time (about 2.7 hours) and a share of those subscriptions.

## 5. How the factory catches bad work

The Reviewer is the only gate, and it is told that the shipped checks are the floor, not the review. In the submitted run every shipped check passed on the first handoff of most items; all six rejections came from the Reviewer's own probes:

| Item | Revision | What the Reviewer found | Fix |
|---|---|---|---|
| #1 | `37d1c43` | A corrupted export, once imported, replaced an acknowledged idempotent response | `d1d75a7` strict import validation |
| #2 | `2021638` | Planner panicked on a valid request at the largest allowed day | `a4c2d07` arbitrary-precision day arithmetic + regression |
| #1 | `d1d75a7` | A subtler corruption (a recorded refusal's message) still slipped through | `0198065` validate the full refusal response |
| #3 | `d1f502d` | A tampered previous-stage plan was accepted during upgrade import | `83e377a` re-derive imported plans with the accepted planner |
| #4 | `d01f772` | Shared-slot fallback counted one slot twice and under-filled plans with negative scores | `14251f6` distinct slot accounting |
| #6 | `313ff7e` | An ordinary 11-package coordinated plan took ~2 s, over the 1 s request limit | `d20e4b4` equivalence-pruned, component-decomposed exact solver |

For the UI stage the Reviewer ran the service, opened `/dashboard` in Chromium and screenshotted every state in `design.md` (initial, loading, empty, error, success, refresh, narrow 375 px) before accepting.

## 6. The incident: a seat taken out mid-stage, recovered without a human

At 12:51 UTC, two minutes after the Builder handed off item #6, the Reviewer's Codex runtime stopped with a provider error: the model's cybersecurity safety filter flagged the request (the track is about software vulnerabilities, so this is a realistic hazard). What happened next, all from the room log:

1. **12:52 — Rooster** saw the error event, classified it as transient, restarted the Reviewer's runtime (`band restart`) and posted `wangreng/reviewer runtime error at 12:51 UTC (transient); runtime restarted (1/2).`
2. **13:10 — Rooster** saw item #6 with no activity from anyone for 20 minutes and signalled its holder.
3. **13:21 — Builder** marked itself blocked on the missing verdict and @-mentioned the Lead, as its mandate says.
4. **13:24 — Lead** stood in under its unresponsive-seat rule: it ran only hard evidence (stage isolation, the test suite, the stage check) and posted `provisional-review-6.md`, explicitly marked *provisional, pending Reviewer*, so the Builder could move on.
5. **13:25 — Reviewer** came back, followed its "after an absence" rule (re-review every provisional verdict before new work), **overturned the provisional accept**, and rejected #6 with a reproducible 1-second timeout on an 11-package plan.
6. **13:38 → 13:40 — Builder** fixed it (`d20e4b4`), the Reviewer accepted and closed stage 3.

Two things this shows. First, liveness and judgment are separated: a script keeps the room moving, a stand-in keeps the work moving, but only the real Reviewer can make a verdict final. Second, the stand-in really was weaker — the Lead's evidence-only check passed a revision that broke a stage-1 requirement — and the protocol was designed for exactly that.

Cost of the incident: about 33 minutes of stage-3 time. Known gap: Rooster restarts a crashed runtime at most twice per seat; it cannot change the prompt that tripped a filter, so a filter that fires on every retry would leave the Lead's provisional verdict standing until the end of the run. A model fallback chain for the Reviewer (switch harness/model and record why) is the next thing we would add.

## 7. What we tried that failed (practice and earlier runs)

We ran the factory five times on the practice toy track and once before on the full Exposure track before this run.

- **First full run: 3 h 35 min, two human inputs.** Codex hit its usage limit mid-run; the Reviewer went silent and the other two seats waited quietly forever, because every seat was purely message-driven and the Lead's mandate allowed silence "while teammates are running". It took a manual runtime restart and one human message (`@reviewer resume`) to finish. That run is not submitted. It produced three changes: the *pull, don't wait* loop with a 10-minute `inbox --wait` timeout; the *before you drop out* status file; and Rooster.
- **An external cron watchdog** (`systemd` timer that woke all seats every 10 minutes) worked but could not say *why* it was waking anyone and could not tell a stall from a crash. Rooster replaced it.
- **Lead closing early.** In a practice run the Lead posted the wrap-up 11 seconds before the Reviewer's stage-done message. Now the wrap-up must quote the Reviewer's final stage-done message.
- **"Zero rejections" was a warning sign, not a success.** A practice run passed with no rejections because the Reviewer only re-ran the shipped tests and missed an empty-body bug it had caught the run before. The Reviewer mandate now requires spec-driven edge-case probes on every handoff.
- **Handoffs as chat text** made the room log hard to follow and let a seat start on a summary instead of the full task. Every handoff is now an attached file.

## 8. Known limitations

- **Artifact attribution.** Every seat passes `--created-by <its own id>` to `band artifact add`, but in Band 0.6.3 the attachments are still credited to the room owner (Reng Wang). The messages that carry them are correctly sent by each seat; the room log shows which seat posted each file.
- **Antigravity usage is self-reported**, not in `usage.json` (§4).
- **Commit author.** All band commits use the result repository's configured identity (`Owner <owner@band.local>`); which seat made a commit is traceable from the handoff message that names its revision.
- **The Builder once replied to a Rooster signal** with a harness `NOT_FOUND (404)` error text (13:10); harmless, but the mandate says not to reply to Rooster.
