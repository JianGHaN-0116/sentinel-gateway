# Sentinel Gateway Data Plane — Makefile
# ========================================

GO        := go
GOFLAGS   := -trimpath -ldflags="-s -w"
CLANG     := clang
BPF_CFLAGS := -O2 -target bpf -D__TARGET_ARCH_x86

.PHONY: all build ebpf clean test lint

all: build

build:
	$(GO) build $(GOFLAGS) -o bin/sentinel-dataplane ./cmd/gateway/

ebpf: capture/xdp_prog.o

capture/xdp_prog.o: capture/xdp_prog.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

clean:
	rm -rf bin/ capture/*.o

test:
	$(GO) test -race -count=1 ./...

lint:
	$(GO) vet ./...
	staticcheck ./...

run: build
	sudo setcap cap_net_raw,cap_sys_admin+eip bin/sentinel-dataplane
	./bin/sentinel-dataplane -config /etc/sentinel/dataplane.yaml
