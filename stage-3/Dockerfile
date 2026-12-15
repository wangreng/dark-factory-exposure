FROM golang:1.23-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY *.go ./

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/exposure .

FROM alpine:3.20

WORKDIR /app
COPY --from=builder /out/exposure /app/exposure
RUN mkdir -p /app/data

ENV PORT=8080
ENV DATA_DIR=/app/data

EXPOSE 8080

CMD ["/app/exposure"]
