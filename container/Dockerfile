FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tunx ./cmd/tunx

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /out/tunx /usr/local/bin/tunx
ENV PORT=3000
EXPOSE 3000
CMD ["/usr/local/bin/tunx", "container"]
