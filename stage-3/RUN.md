# Exposure — Stage 3

## Build and Run

```bash
docker build -t exposure-stage-3 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-3
```

## Configuration

- `PORT`: HTTP listen port (default `8080`).
- `DATA_DIR`: Directory for the append-only event log `events.jsonl` (default `/app/data`).

## Endpoints

- HTTP API (`plain`, `wren`, `heron`, `crane` ecosystems, release `requires`, top-level `via`, coordinated shared-slot plans, yanks, freezes, `as_of` history, Stage 1/2/3 import/export)
- Operations Dashboard: `GET /dashboard`

## Tests

```bash
go test -count=1 -race -v ./...
```
