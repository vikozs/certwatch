BINARY := certwatch
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet fixtures clean install
build:
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/certwatch
test:
	go test ./...
vet:
	go vet ./...
fixtures:
	go run hack/genfixtures.go
install:
	go install -ldflags "$(LDFLAGS)" ./cmd/certwatch
clean:
	rm -f $(BINARY)
