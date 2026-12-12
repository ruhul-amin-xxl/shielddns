FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -ldflags "-s -w" -o /out/shielddns ./cmd/shielddns

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /etc/shielddns
COPY --from=builder /out/shielddns /usr/local/bin/shielddns
EXPOSE 53/udp 53/tcp 3080/tcp
ENTRYPOINT ["shielddns", "run", "--dns", "0.0.0.0:53", "--http", "0.0.0.0:3080"]
