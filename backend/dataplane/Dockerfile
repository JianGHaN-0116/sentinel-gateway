# Sentinel Gateway — Data Plane Dockerfile
# Go high-performance packet processing engine
FROM golang:1.22-alpine AS builder

# Use Tsinghua mirror for faster apk downloads
RUN sed -i 's|dl-cdn.alpinelinux.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apk/repositories

# Install build deps: CGO for cilium/ebpf, clang for eBPF/XDP compilation
RUN apk add --no-cache gcc musl-dev linux-headers libbpf-dev clang llvm

ENV GOPROXY=https://goproxy.cn,direct
WORKDIR /src

# Pre-cache dependencies
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Compile eBPF/XDP program for AF_XDP mode
RUN clang -O2 -target bpf -D__TARGET_ARCH_x86 \
    -c capture/xdp_prog.c -o capture/xdp_prog.o

# Remove the C source so Go doesn't try to compile it
RUN rm -f capture/xdp_prog.c

# Build the data plane binary
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w -extldflags '-static'" \
    -o /sentinel-dataplane ./cmd/gateway/

FROM alpine:3.20

RUN apk add --no-cache libbpf ca-certificates && \
    adduser -D -s /bin/bash sentinel

# Copy binary and XDP object
COPY --from=builder /sentinel-dataplane /usr/local/bin/sentinel-dataplane
COPY --from=builder /src/capture/xdp_prog.o /var/lib/sentinel/xdp_prog.o

# Create Tor pcap output directory with correct permissions
RUN mkdir -p /var/lib/sentinel/tor_captures && chown sentinel:sentinel /var/lib/sentinel/tor_captures

# Grant CAP_NET_RAW to the binary so the non-root sentinel user can create AF_PACKET sockets
RUN apk add --no-cache libcap && setcap cap_net_raw+ep /usr/local/bin/sentinel-dataplane

USER sentinel
ENTRYPOINT ["sentinel-dataplane"]
CMD ["-config", "/etc/sentinel/dataplane.yaml"]
