.PHONY: build test vet fmt clean

build:
	CGO_ENABLED=0 go build -trimpath -o bin/agentguard ./cmd/agentguard

test:
	go test ./... -count=1 -v

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal integration

clean:
	rm -rf bin
