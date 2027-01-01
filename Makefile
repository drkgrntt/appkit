all: generate build vet test

# ui_templ.go is committed, since apps compile the library as published. The
# version is the one in go.mod and in each app.
generate:
	go run github.com/a-h/templ/cmd/templ@v0.3.977 generate

build:
	go build ./...

vet:
	go vet ./...

# The db tests start a Postgres container, so Docker must be running.
test:
	go test ./...

.PHONY: all generate build vet test
