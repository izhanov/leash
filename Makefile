# leash build entry points.
# BPF code generation and root tests need Linux; on macOS run them in a
# container, on the kernel of the Docker VM:
#   make docker-generate
#   make docker-test
# Builds and unit tests work on the host as well.

GOARCH    ?= $(shell go env GOARCH)
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE     ?= leashd:$(VERSION)
DEV_IMAGE ?= leash-dev
BIN       := bin
LDFLAGS   := -s -w -X main.version=$(VERSION)
GOBUILD   := CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go build -ldflags '$(LDFLAGS)'

.PHONY: all generate gen-bpf gen-proto build test vmtest lint clean image dev-image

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

# The daemon's image, for deploy/k8s. For another architecture or a
# registry: make image IMAGE=registry.example.com/leashd:v0.1.0 PLATFORM=linux/amd64
PLATFORM ?=
image:
	docker build $(if $(PLATFORM),--platform $(PLATFORM)) --build-arg VERSION=$(VERSION) -t $(IMAGE) .

dev-image:
	docker build -q --target dev -t $(DEV_IMAGE) .

# Run any target in the dev container: make docker-<target>. It runs as
# root in the host's pid namespace, as leashd does on a node, so "make
# docker-test" runs the BPF tests too. The Go caches live in volumes.
docker-%: dev-image
	docker run --rm --privileged --pid=host \
		-v $(CURDIR):/src -w /src \
		-v /sys/fs/bpf:/sys/fs/bpf \
		-v /sys/kernel/security:/sys/kernel/security:ro \
		-v /sys/kernel/tracing:/sys/kernel/tracing \
		-v leash-gomod:/root/go/pkg/mod \
		-v leash-gocache:/root/.cache/go-build \
		$(DEV_IMAGE) make $*
