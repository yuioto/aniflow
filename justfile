set dotenv-load := false

run *args:
    go run ./cmd/aniflow {{args}}

build:
    go build -trimpath -ldflags="-s -w" -o aniflow ./cmd/aniflow

build-linux-amd64:
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/aniflow-linux-amd64 ./cmd/aniflow

build-linux-arm64:
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/aniflow-linux-arm64 ./cmd/aniflow

test:
    go test -race -v ./...

check:
    go vet ./...
    go test -race ./...
