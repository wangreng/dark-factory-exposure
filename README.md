# Dark Factory — Exposure (Reng Wang)

Starfield x BAND: Dark Factory, track **Exposure**. Solo entry by Reng Wang (GitHub `wangreng`).

A three-seat Band Desktop factory — **Lead**, **Builder**, **Reviewer** — plus **Rooster**, a non-LLM timing script, built the Exposure patch-planning service through all four stages in one room, with no human input after the single dispatch message.

| | |
|---|---|
| Stages reached | **4 of 4** — every folder claims its stage in an isolated `harness run --all` (share 1.0 each) |
| Shipped checks at the final revision | Stage 1 8/8 · Stage 2 12/12 · Stage 3 6/6 · Stage 4 6/6 |
| Delivery time (first → last seat message) | **2 h 29 min** (11:35:56 → 14:05:09 UTC, 2026-12-15) |
| Human input in the run | One message: the dispatch with the four specs. No steering, restarts or reruns |
| Reviewer verdicts | 8 items, 6 rejections that changed the code, 0 escalations |
| Incident recovered by the factory | Reviewer runtime killed by a model safety filter mid-stage-3; recovered by Rooster → Lead stand-in → Reviewer sign-off (see FACTORY.md §6) |

## How to read this repository

| Path | What it is |
|---|---|
| [`FACTORY.md`](FACTORY.md) | The factory: seats, setup, design choices, cost and time, how it catches and recovers from bad work, what failed before this run |
| [`mandates/`](mandates/) | One generic mandate per seat (`lead.md`, `builder.md`, `reviewer.md`, `rooster.md`), each starting with its harness, model and effort |
| [`factory/rooster/`](factory/rooster/) | Rooster's script and systemd unit (part of the factory, published in full) |
| [`room.json`](room.json) | The full room session, downloaded from the Band console, unedited |
| [`usage.json`](usage.json) | `harness usage` output (Codex only; Antigravity seats are reported in FACTORY.md) |
| `stage-1/` … `stage-4/` | One complete Go service per stage, each with its `Dockerfile` and `RUN.md`; every stage is the previous folder copied forward and extended |

Every commit under `stage-N/` was made by the band (Builder seat). The only commits made outside the room are the factory setup commit before the run (`2301d11`: mandates + Rooster) and the documentation commit that adds this README and FACTORY.md after the run.

## Running a stage

```sh
cd stage-4
docker build -t exposure-stage-4 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
# dashboard: http://localhost:8080/dashboard
```

Each folder's `RUN.md` has the details. Stage 2 onward serve the operations dashboard at `GET /dashboard`.

## Revisions the Reviewer accepted

| Stage | Accepted revision | Items |
|---|---|---|
| 1 | `0198065` | #1 core service + event log, #2 patch planner |
| 2 | `14251f6` | #3 ecosystems/versions/yanks/freezes/import, #4 shared-slot planner + dashboard |
| 3 | `d20e4b4` | #5 requires/via/history, #6 coordinated planner |
| 4 | `ffb4403` | #7 revisions/late scans/accepted risk, #8 planner + import/export |
