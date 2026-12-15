# Exposure — Stage 2

## Build and Run

```bash
docker build -t exposure-stage-2 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-2
```

## Configuration

- `PORT`: HTTP listen port (default `8080`).
- `DATA_DIR`: Directory for the append-only event log `events.jsonl` (default `/app/data`).

## Endpoints

- HTTP API (`plain`, `wren`, `heron`, `crane` ecosystems, shared-slot plans, yanks, freezes, Stage 1/2 import/export)
- Operations Dashboard: `GET /dashboard`

## Tests

```bash
go test -count=1 -race -v ./...
```
