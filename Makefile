# leash build entry points.
# BPF code generation and root tests run inside a Lima VM (deploy/lima):
#   make vm-generate              # in leash-dev
#   make vm-vmtest VM=leash-515   # in the 5.15 VM
# Builds and unit tests work on the host as well.

GOARCH  ?= $(shell go env GOARCH)
VM      ?= leash-dev
BIN     := bin
LDFLAGS := -s -w
GOBUILD := CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go build -ldflags '$(LDFLAGS)'

.PHONY: all generate gen-bpf gen-proto build test vmtest lint clean

all: build

generate: gen-bpf gen-proto

gen-bpf:
	go generate ./internal/loader/...

gen-proto:
	go tool -modfile=tools/go.mod buf generate

build:
	$(GOBUILD) -o $(BIN)/leashd ./cmd/leashd

test:
	go test ./...

# Same tests as root: BPF tests skip themselves unless euid is 0.
vmtest:
	go test -exec sudo ./...

lint:
	go vet ./...

clean:
	rm -rf $(BIN)

# Run any target inside a Lima VM: make vm-<target> [VM=leash-515]
vm-%:
	limactl shell --workdir $(CURDIR) $(VM) make $*
