// SPDX-License-Identifier: GPL-2.0
// Sentinel Gateway — AF_XDP eBPF Program
// Performs L2/L3/L4 parsing and redirects packets to userspace AF_XDP sockets.
// This is the first stage of the 10Gbps data plane pipeline.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Maximum number of AF_XDP sockets (one per RX queue)
#define MAX_XDP_SOCKETS 16

// Redirect map: XDP socket per RX queue
struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, MAX_XDP_SOCKETS);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} xsks_map SEC(".maps");

// Per-CPU statistics counters
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

enum stat_key {
    STAT_RX_PACKETS = 0,
    STAT_RX_BYTES   = 1,
    STAT_REDIRECTED = 2,
    STAT_DROPPED    = 3,
};

static __always_inline void record_stat(enum stat_key key, __u64 delta) {
    __u32 k = key;
    __u64 *val = bpf_map_lookup_elem(&stats_map, &k);
    if (val)
        __sync_fetch_and_add(val, delta);
}

SEC("xdp")
int sentinel_xdp(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    // Parse Ethernet header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;

    __u64 pkt_len = data_end - data;
    record_stat(STAT_RX_PACKETS, 1);
    record_stat(STAT_RX_BYTES, pkt_len);

    __u32 queue_idx = 0;

    // Parse based on EtherType
    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > data_end)
            return XDP_DROP;

        __u8 protocol = ip->protocol;
        __u16 src_port = 0, dst_port = 0;

        if (protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = (void *)(ip + 1);
            if ((void *)(tcp + 1) > data_end)
                return XDP_DROP;
            src_port = bpf_ntohs(tcp->source);
            dst_port = bpf_ntohs(tcp->dest);
        } else if (protocol == IPPROTO_UDP) {
            struct udphdr *udp = (void *)(ip + 1);
            if ((void *)(udp + 1) > data_end)
                return XDP_DROP;
            src_port = bpf_ntohs(udp->source);
            dst_port = bpf_ntohs(udp->dest);
        }

        // Simple RSS: use port hash to select queue
        queue_idx = (src_port + dst_port) % MAX_XDP_SOCKETS;

    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > data_end)
            return XDP_DROP;

        __u8 nexthdr = ip6->nexthdr;
        __u16 src_port = 0, dst_port = 0;

        if (nexthdr == IPPROTO_TCP) {
            struct tcphdr *tcp = (void *)(ip6 + 1);
            if ((void *)(tcp + 1) > data_end)
                return XDP_DROP;
            src_port = bpf_ntohs(tcp->source);
            dst_port = bpf_ntohs(tcp->dest);
        } else if (nexthdr == IPPROTO_UDP) {
            struct udphdr *udp = (void *)(ip6 + 1);
            if ((void *)(udp + 1) > data_end)
                return XDP_DROP;
            src_port = bpf_ntohs(udp->source);
            dst_port = bpf_ntohs(udp->dest);
        }

        queue_idx = (src_port + dst_port) % MAX_XDP_SOCKETS;

    } else {
        // Non-IP traffic: pass through
        return XDP_PASS;
    }

    // Redirect to AF_XDP socket for this queue
    if (bpf_redirect_map(&xsks_map, queue_idx, XDP_PASS) == XDP_REDIRECT) {
        record_stat(STAT_REDIRECTED, 1);
        return XDP_REDIRECT;
    }

    record_stat(STAT_DROPPED, 1);
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
