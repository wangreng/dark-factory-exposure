# Exposure — Stage 1

## Build and Run

```bash
docker build -t exposure-stage-1 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-1
```

## Configuration

- `PORT`: HTTP listen port (default `8080`).
- `DATA_DIR`: Directory for the append-only event log `events.jsonl` (default `/app/data`).

## Tests

```bash
go test -race -v ./...
```
