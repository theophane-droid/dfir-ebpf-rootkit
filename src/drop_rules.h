#ifndef DROP_RULES_H
#define DROP_RULES_H

#define MAX_DROP_RULES 64

#define DROP_DIR_INGRESS (1 << 0)
#define DROP_DIR_EGRESS  (1 << 1)
#define DROP_DIR_BOTH    (DROP_DIR_INGRESS | DROP_DIR_EGRESS)

struct drop_rule {
    __u16 port;
    __u8 direction;
    __u8 drop_percent;
};

struct event {
    __u32 pid;
    __u32 ifindex;
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u16 rule_index;
    __u8 proto;
    __u8 direction;
    __u8 dropped;
    __u8 drop_percent;
};

#endif
