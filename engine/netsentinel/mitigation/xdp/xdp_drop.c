// SPDX-License-Identifier: GPL-2.0
// NetSentinel eBPF/XDP high-speed IPv4 drop filter (Linux only).
// Drops packets whose IPv4 source address exists in the `blocked_ips` BPF hash map
// at the NIC driver layer before sk_buff allocation.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);   // IPv4 source address in network byte order
    __type(value, __u64); // Dropped packet counter
    __uint(max_entries, 65536);
} blocked_ips SEC(".maps");

SEC("xdp")
int netsentinel_xdp_drop(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u32 src_ip = ip->saddr;
    __u64 *drop_count = bpf_map_lookup_elem(&blocked_ips, &src_ip);
    if (drop_count) {
        __sync_fetch_and_add(drop_count, 1);
        return XDP_DROP;
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
