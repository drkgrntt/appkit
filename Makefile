all: build vet test

build:
	go build ./...

vet:
	go vet ./...

# The db tests start a Postgres container, so Docker must be running.
test:
	go test ./...

.PHONY: all build vet test
