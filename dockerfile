# ---- Stage 1: build ----
FROM golang:1.25-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./

RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -o /bin/api ./cmd/api

# ---- Stage 2: run ----
FROM alpine:3.19

RUN apk add --no-cache ca-certificates \
    && adduser -D appuser

WORKDIR /app
COPY --from=builder /bin/api /app/api

USER appuser

EXPOSE 8080

ENTRYPOINT ["/app/api"]