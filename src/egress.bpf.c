// egress.bpf.c
#include <linux/bpf.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "drop_rules.h"

#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

char LICENSE[] SEC("license") = "GPL";

struct iphdr_lite {
    __u8  version_ihl;
    __u8  tos;
    __u16 tot_len;
    __u16 id;
    __u16 frag_off;
    __u8  ttl;
    __u8  protocol;
    __u16 check;
    __u32 saddr;
    __u32 daddr;
};

struct tcphdr_lite {
    __u16 source;
    __u16 dest;
};

struct udphdr_lite {
    __u16 source;
    __u16 dest;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} rule_count SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_DROP_RULES);
    __type(key, __u32);
    __type(value, struct drop_rule);
} drop_rules SEC(".maps");

static __always_inline __u32 flow_hash(__u32 saddr,
                                       __u32 daddr,
                                       __u16 sport,
                                       __u16 dport,
                                       __u8 proto,
                                       __u8 direction)
{
    __u32 h = 0x811c9dc5;

    h = (h ^ saddr) * 0x01000193;
    h = (h ^ daddr) * 0x01000193;
    h = (h ^ ((__u32)sport << 16 | dport)) * 0x01000193;
    h = (h ^ ((__u32)proto << 8 | direction)) * 0x01000193;

    h ^= h >> 16;
    h *= 0x7feb352d;
    h ^= h >> 15;
    h *= 0x846ca68b;
    h ^= h >> 16;

    return h;
}

static __always_inline int should_drop_flow(const struct drop_rule *rule,
                                            __u32 saddr,
                                            __u32 daddr,
                                            __u16 sport,
                                            __u16 dport,
                                            __u8 proto,
                                            __u8 direction)
{
    __u32 h;

    if (rule->drop_percent == 0)
        return 0;

    if (rule->drop_percent >= 100)
        return 1;

    h = flow_hash(saddr, daddr, sport, dport, proto, direction);
    return (h % 100) < rule->drop_percent;
}

static __always_inline int rule_matches(const struct drop_rule *rule,
                                        __u16 dport,
                                        __u8 direction)
{
    if (rule->port != dport)
        return 0;

    if ((rule->direction & direction) == 0)
        return 0;

    if (rule->drop_percent > 100)
        return 0;

    return 1;
}

static __always_inline void emit_event(struct __sk_buff *skb,
                                       const struct iphdr_lite *ip,
                                       __u16 sport,
                                       __u16 dport,
                                       __u32 rule_index,
                                       __u8 direction,
                                       const struct drop_rule *rule,
                                       int dropped)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

    if (!e)
        return;

    e->pid = 0;
    e->ifindex = skb->ifindex;
    e->saddr = ip->saddr;
    e->daddr = ip->daddr;
    e->sport = sport;
    e->dport = dport;
    e->rule_index = rule_index;
    e->proto = ip->protocol;
    e->direction = direction;
    e->dropped = dropped ? 1 : 0;
    e->drop_percent = rule->drop_percent;

    bpf_ringbuf_submit(e, 0);
}

static __always_inline int handle_packet(struct __sk_buff *skb, __u8 direction)
{
    struct iphdr_lite ip = {};
    __u32 zero = 0;
    __u32 *configured_rules;
    __u32 count;
    __u32 ip_header_len;
    __u16 frag_off;
    __u16 sport = 0;
    __u16 dport = 0;

    if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)) < 0)
        return 1;

    // IPv4 only
    if ((ip.version_ihl >> 4) != 4)
        return 1;

    if (ip.protocol != IPPROTO_TCP && ip.protocol != IPPROTO_UDP)
        return 1;

    frag_off = bpf_ntohs(ip.frag_off);
    if (frag_off & 0x1fff)
        return 1;

    ip_header_len = (ip.version_ihl & 0x0f) * 4;

    if (ip_header_len < sizeof(struct iphdr_lite))
        return 1;

    if (ip.protocol == IPPROTO_TCP) {
        struct tcphdr_lite tcp = {};

        if (bpf_skb_load_bytes(skb, ip_header_len, &tcp, sizeof(tcp)) < 0)
            return 1;

        sport = bpf_ntohs(tcp.source);
        dport = bpf_ntohs(tcp.dest);
    } else {
        struct udphdr_lite udp = {};

        if (bpf_skb_load_bytes(skb, ip_header_len, &udp, sizeof(udp)) < 0)
            return 1;

        sport = bpf_ntohs(udp.source);
        dport = bpf_ntohs(udp.dest);
    }

    configured_rules = bpf_map_lookup_elem(&rule_count, &zero);
    if (!configured_rules)
        return 1;

    count = *configured_rules;
    if (count > MAX_DROP_RULES)
        count = MAX_DROP_RULES;

    #pragma clang loop unroll(full)
    for (__u32 idx = 0; idx < MAX_DROP_RULES; idx++) {
        __u32 key = idx;
        struct drop_rule *rule;
        int dropped;

        if (idx >= count)
            break;

        rule = bpf_map_lookup_elem(&drop_rules, &key);
        if (!rule)
            continue;

        if (!rule_matches(rule, dport, direction))
            continue;

        dropped = should_drop_flow(rule,
                                   ip.saddr,
                                   ip.daddr,
                                   sport,
                                   dport,
                                   ip.protocol,
                                   direction);

        emit_event(skb, &ip, sport, dport, idx, direction, rule, dropped);

        return dropped ? 0 : 1;
    }

    return 1;
}

SEC("cgroup_skb/ingress")
int on_ingress(struct __sk_buff *skb)
{
    return handle_packet(skb, DROP_DIR_INGRESS);
}

SEC("cgroup_skb/egress")
int on_egress(struct __sk_buff *skb)
{
    return handle_packet(skb, DROP_DIR_EGRESS);
}
