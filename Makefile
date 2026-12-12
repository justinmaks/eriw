.PHONY: all build test e2e fuzz lint

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/eriw ./cmd/eriw

test:
	go test -race ./...
	sh test/install_test.sh

e2e:
	./test/e2e/run.sh

fuzz:
	go test ./internal/capture -fuzz FuzzPacket -fuzztime 60s
	go test ./internal/collect -fuzz FuzzParsers -fuzztime 60s

lint:
	go vet ./...
	test -z "$$(gofmt -l .)"
