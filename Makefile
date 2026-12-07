BIN     := bin/beaconhunt
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint demo serve docker clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/beaconhunt

test:
	go test -race ./...

lint:
	golangci-lint run ./...

demo: build
	$(BIN) demo -seed 7 -end 2026-11-30T21:00:00Z -span 6h -out testdata/conn.log -allow-out testdata/allow.txt

serve: build
	$(BIN) serve -demo

docker:
	docker build --build-arg VERSION=$(VERSION) -t beaconhunt:$(VERSION) .

clean:
	rm -rf bin dist
