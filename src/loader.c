#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include "drop_rules.h"
#include "egress.skel.h"

#define DEFAULT_CGROUP_PATH "/sys/fs/cgroup"
#define DEFAULT_STATS_INTERVAL 5
#define MAX_RULE_TEXT 256

static volatile sig_atomic_t exiting = 0;

struct loader_config {
    const char *cgroup_path;
    unsigned int stats_interval;
    int verbose;
    struct drop_rule rules[MAX_DROP_RULES];
    __u32 rule_count;
};

struct runtime_state {
    struct drop_rule rules[MAX_DROP_RULES];
    __u64 matched[MAX_DROP_RULES];
    __u64 dropped[MAX_DROP_RULES];
    __u64 passed[MAX_DROP_RULES];
    __u32 rule_count;
    unsigned int stats_interval;
    time_t last_stats;
    int verbose;
};

static void sig_handler(int signo)
{
    (void)signo;
    exiting = 1;
}


static const char *direction_name(__u8 direction)
{
    switch (direction) {
    case DROP_DIR_INGRESS:
        return "in";
    case DROP_DIR_EGRESS:
        return "out";
    case DROP_DIR_BOTH:
        return "both";
    default:
        return "unknown";
    }
}



static int add_rule(struct loader_config *cfg,
                    __u16 port,
                    __u8 direction,
                    __u8 drop_percent,
                    const char *origin,
                    int line_no)
{
    struct drop_rule *rule;

    if (cfg->rule_count >= MAX_DROP_RULES) {
        fprintf(stderr,
                "%s:%d: too many rules, max is %u\n",
                origin,
                line_no,
                MAX_DROP_RULES);
        return -1;
    }

    rule = &cfg->rules[cfg->rule_count++];
    rule->port = port;
    rule->direction = direction;
    rule->drop_percent = drop_percent;
    return 0;
}


static int add_hardcoded_rules(struct loader_config *cfg)
{
    return add_rule(cfg,
                    514,
                    DROP_DIR_EGRESS,
                    100,
                    "hardcoded",
                    1);
    return add_rule(cfg,
                    6514,
                    DROP_DIR_EGRESS,
                    100,
                    "hardcoded",
                    1);
    return add_rule(cfg,
                    5044,
                    DROP_DIR_EGRESS,
                    100,
                    "hardcoded",
                    1);
    return add_rule(cfg,
                    24224,
                    DROP_DIR_EGRESS,
                    100,
                    "hardcoded",
                    1);
}


static void bump_memlock_rlimit(void)
{
    struct rlimit rlim = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };

    if (setrlimit(RLIMIT_MEMLOCK, &rlim) < 0)
        fprintf(stderr, "warning: failed to raise RLIMIT_MEMLOCK: %s\n", strerror(errno));
}

static int configure_bpf_rules(struct egress_bpf *skel,
                               const struct loader_config *cfg)
{
    int rules_fd = bpf_map__fd(skel->maps.drop_rules);
    int count_fd = bpf_map__fd(skel->maps.rule_count);
    __u32 zero = 0;

    for (__u32 i = 0; i < cfg->rule_count; i++) {
        __u32 key = i;

        if (bpf_map_update_elem(rules_fd, &key, &cfg->rules[i], BPF_ANY) < 0) {
            perror("bpf_map_update_elem(drop_rules)");
            return -1;
        }
    }

    if (bpf_map_update_elem(count_fd, &zero, &cfg->rule_count, BPF_ANY) < 0) {
        perror("bpf_map_update_elem(rule_count)");
        return -1;
    }

    return 0;
}

static void print_configured_rules(const struct loader_config *cfg)
{
    if (cfg->rule_count == 0) {
        printf("no drop rules configured; all IPv4 TCP/UDP traffic is allowed\n");
        return;
    }

    printf("configured drop rules:\n");
    for (__u32 i = 0; i < cfg->rule_count; i++) {
        printf("  rule=%u port=%u direction=%s drop=%u%%\n",
               i,
               cfg->rules[i].port,
               direction_name(cfg->rules[i].direction),
               cfg->rules[i].drop_percent);
    }
}

static void print_event(const struct event *e)
{
    char src[INET_ADDRSTRLEN];
    char dst[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &e->saddr, src, sizeof(src));
    inet_ntop(AF_INET, &e->daddr, dst, sizeof(dst));

    printf("%s rule=%u pid=%u ifindex=%u proto=%s direction=%s "
           "%s:%u -> %s:%u drop=%u%%\n",
           e->dropped ? "drop" : "pass",
           e->rule_index,
           e->pid,
           e->ifindex,
           e->proto == IPPROTO_TCP ? "TCP" : "UDP",
           direction_name(e->direction),
           src,
           e->sport,
           dst,
           e->dport,
           e->drop_percent);
}

static void print_stats(struct runtime_state *state, int force)
{
    time_t now = time(NULL);

    if (state->rule_count == 0)
        return;

    if (!force &&
        state->last_stats != 0 &&
        now - state->last_stats < (time_t)state->stats_interval)
        return;

    state->last_stats = now;

    printf("stats:\n");
    for (__u32 i = 0; i < state->rule_count; i++) {
        double observed_drop = 0.0;

        if (state->matched[i] > 0) {
            observed_drop =
                ((double)state->dropped[i] * 100.0) / (double)state->matched[i];
        }

        printf("  rule=%u port=%u direction=%s configured_drop=%u%% "
               "matched=%llu dropped=%llu passed=%llu observed_drop=%.1f%%\n",
               i,
               state->rules[i].port,
               direction_name(state->rules[i].direction),
               state->rules[i].drop_percent,
               (unsigned long long)state->matched[i],
               (unsigned long long)state->dropped[i],
               (unsigned long long)state->passed[i],
               observed_drop);
    }
}

static int handle_event(void *ctx, void *data, size_t len)
{
    struct runtime_state *state = ctx;
    const struct event *e = data;

    if (len < sizeof(*e))
        return 0;

    if (e->rule_index >= state->rule_count)
        return 0;

    state->matched[e->rule_index]++;
    if (e->dropped)
        state->dropped[e->rule_index]++;
    else
        state->passed[e->rule_index]++;

    if (state->verbose)
        print_event(e);

    return 0;
}

int main(int argc, char **argv)
{
    struct loader_config cfg = {
        .cgroup_path = DEFAULT_CGROUP_PATH,
        .stats_interval = DEFAULT_STATS_INTERVAL,
    };
    struct runtime_state state = {};
    struct egress_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    int cgroup_fd = -1;
    int err = 0;

    setvbuf(stdout, NULL, _IOLBF, 0);

    if (add_hardcoded_rules(&cfg) < 0)
        return 1;

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    bump_memlock_rlimit();

    skel = egress_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "failed to open/load BPF skeleton\n");
        return 1;
    }

    if (configure_bpf_rules(skel, &cfg) < 0) {
        err = 1;
        goto cleanup;
    }

    cgroup_fd = open(cfg.cgroup_path, O_RDONLY);
    if (cgroup_fd < 0) {
        perror("open cgroup");
        err = 1;
        goto cleanup;
    }

    skel->links.on_ingress = bpf_program__attach_cgroup(
        skel->progs.on_ingress,
        cgroup_fd
    );

    if (!skel->links.on_ingress) {
        fprintf(stderr, "failed to attach cgroup ingress program\n");
        err = 1;
        goto cleanup;
    }

    skel->links.on_egress = bpf_program__attach_cgroup(
        skel->progs.on_egress,
        cgroup_fd
    );

    if (!skel->links.on_egress) {
        fprintf(stderr, "failed to attach cgroup egress program\n");
        err = 1;
        goto cleanup;
    }

    memcpy(state.rules, cfg.rules, sizeof(cfg.rules));
    state.rule_count = cfg.rule_count;
    state.stats_interval = cfg.stats_interval;
    state.verbose = cfg.verbose;

    rb = ring_buffer__new(
        bpf_map__fd(skel->maps.events),
        handle_event,
        &state,
        NULL
    );

    if (!rb) {
        fprintf(stderr, "failed to create ring buffer\n");
        err = 1;
        goto cleanup;
    }

    printf("listening on cgroup: %s\n", cfg.cgroup_path);
    printf("stats interval: %us\n", cfg.stats_interval);
    print_configured_rules(&cfg);

    while (!exiting) {
        err = ring_buffer__poll(rb, 100);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "ring_buffer__poll error: %d\n", err);
            err = 1;
            break;
        }

        print_stats(&state, 0);
        err = 0;
    }

    print_stats(&state, 1);

cleanup:
    ring_buffer__free(rb);

    if (cgroup_fd >= 0)
        close(cgroup_fd);

    egress_bpf__destroy(skel);
    return err;
}
