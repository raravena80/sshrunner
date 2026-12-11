GOPKG_BASE := github.com/raravena80/sshrunner
GOPKGS := $(shell go list ./...)
COVER_MODE := atomic
GOFILES := $(shell find . -name '*.go' -not -path './vendor/*')

VERSION := $(shell cat VERSION)
CTIMEVAR := -X $(GOPKG_BASE)/cmd.Version=$(VERSION)
GO_LDFLAGS := -ldflags "-w $(CTIMEVAR)"

default: build

workdir:
	mkdir -p workdir

build: workdir/sshrunner

build-native: $(GOFILES)
	mkdir -p workdir
	go build $(GO_LDFLAGS) -o workdir/sshrunner .

workdir/sshrunner: $(GOFILES)
	mkdir -p workdir
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build $(GO_LDFLAGS) -o workdir/sshrunner.linux.amd64 .

test: test-all

test-all:
	@go test -v -race $(GOPKGS)

cover:
	mkdir -p cover
	go test -v -race -coverprofile=cover/coverage.out -covermode=$(COVER_MODE) ./...

clean:
	rm -rf cover workdir

.PHONY: default test test-all cover build build-native clean
