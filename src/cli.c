static char *trim(char *text)
{
    char *end;

    while (*text && isspace((unsigned char)*text))
        text++;

    if (*text == '\0')
        return text;

    end = text + strlen(text) - 1;
    while (end > text && isspace((unsigned char)*end))
        *end-- = '\0';

    return text;
}
static int parse_direction(const char *text, __u8 *direction)
{
    if (!strcasecmp(text, "in") ||
        !strcasecmp(text, "ingress") ||
        !strcasecmp(text, "incoming") ||
        !strcasecmp(text, "entrant") ||
        !strcasecmp(text, "entrants")) {
        *direction = DROP_DIR_INGRESS;
        return 0;
    }

    if (!strcasecmp(text, "out") ||
        !strcasecmp(text, "egress") ||
        !strcasecmp(text, "outgoing") ||
        !strcasecmp(text, "sortant") ||
        !strcasecmp(text, "sortants")) {
        *direction = DROP_DIR_EGRESS;
        return 0;
    }

    if (!strcasecmp(text, "both") ||
        !strcasecmp(text, "all") ||
        !strcasecmp(text, "any") ||
        !strcasecmp(text, "in/out") ||
        !strcasecmp(text, "entrant/sortant")) {
        *direction = DROP_DIR_BOTH;
        return 0;
    }

    return -1;
}

static int parse_interval(const char *text, unsigned int *interval)
{
    char *end = NULL;
    unsigned long value;

    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || end == text || *end != '\0' || value == 0 || value > 3600)
        return -1;

    *interval = (unsigned int)value;
    return 0;
}

static int parse_port(const char *text, __u16 *port)
{
    char *end = NULL;
    unsigned long value;

    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno || end == text || *end != '\0' || value == 0 || value > 65535)
        return -1;

    *port = (__u16)value;
    return 0;
}

static int parse_percent(const char *text, __u8 *percent)
{
    char buffer[16];
    char *end = NULL;
    size_t len;
    unsigned long value;

    if (strlen(text) >= sizeof(buffer))
        return -1;

    strcpy(buffer, text);
    len = strlen(buffer);
    if (len > 0 && buffer[len - 1] == '%')
        buffer[len - 1] = '\0';

    errno = 0;
    value = strtoul(buffer, &end, 10);
    if (errno || end == buffer || *end != '\0' || value > 100)
        return -1;

    *percent = (__u8)value;
    return 0;
}
static int parse_ports(struct loader_config *cfg,
                       char *ports,
                       __u8 direction,
                       __u8 drop_percent,
                       const char *origin,
                       int line_no)
{
    char *saveptr = NULL;
    char *part;
    int seen = 0;

    for (part = strtok_r(ports, ",", &saveptr);
         part != NULL;
         part = strtok_r(NULL, ",", &saveptr)) {
        __u16 port;
        char *port_text = trim(part);

        seen = 1;
        if (parse_port(port_text, &port) < 0) {
            fprintf(stderr,
                    "%s:%d: invalid port '%s'\n",
                    origin,
                    line_no,
                    port_text);
            return -1;
        }

        if (add_rule(cfg, port, direction, drop_percent, origin, line_no) < 0)
            return -1;
    }

    if (!seen) {
        fprintf(stderr, "%s:%d: empty port list\n", origin, line_no);
        return -1;
    }

    return 0;
}


static int parse_rule_text(struct loader_config *cfg,
                           const char *text,
                           const char *origin,
                           int line_no)
{
    char buffer[MAX_RULE_TEXT];
    char *comment;
    char *line;
    char *tokens[3] = {};
    char *saveptr = NULL;
    char *token;
    const char *separator = " \t\r\n";
    __u8 direction;
    __u8 drop_percent;
    int i = 0;

    if (strlen(text) >= sizeof(buffer)) {
        fprintf(stderr, "%s:%d: rule is too long\n", origin, line_no);
        return -1;
    }

    strcpy(buffer, text);
    comment = strchr(buffer, '#');
    if (comment)
        *comment = '\0';

    line = trim(buffer);
    if (*line == '\0')
        return 0;

    if (strchr(line, ':')) {
        separator = ":";
    }

    for (token = strtok_r(line, separator, &saveptr);
         token != NULL;
         token = strtok_r(NULL, separator, &saveptr)) {
        if (i >= 3) {
            fprintf(stderr,
                    "%s:%d: expected '<ports> <direction> <drop%%>'\n",
                    origin,
                    line_no);
            return -1;
        }
        tokens[i++] = trim(token);
    }

    if (i != 3) {
        fprintf(stderr,
                "%s:%d: expected '<ports> <direction> <drop%%>'\n",
                origin,
                line_no);
        return -1;
    }

    if (parse_direction(tokens[1], &direction) < 0) {
        fprintf(stderr,
                "%s:%d: invalid direction '%s'\n",
                origin,
                line_no,
                tokens[1]);
        return -1;
    }

    if (parse_percent(tokens[2], &drop_percent) < 0) {
        fprintf(stderr,
                "%s:%d: invalid drop percentage '%s'\n",
                origin,
                line_no,
                tokens[2]);
        return -1;
    }

    return parse_ports(cfg, tokens[0], direction, drop_percent, origin, line_no);
}

static int parse_rules_file(struct loader_config *cfg, const char *path)
{
    FILE *file;
    char line[MAX_RULE_TEXT];
    int line_no = 0;

    file = fopen(path, "r");
    if (!file) {
        perror(path);
        return -1;
    }

    while (fgets(line, sizeof(line), file)) {
        line_no++;
        if (parse_rule_text(cfg, line, path, line_no) < 0) {
            fclose(file);
            return -1;
        }
    }

    if (ferror(file)) {
        perror(path);
        fclose(file);
        return -1;
    }

    fclose(file);
    return 0;
}
static void usage(const char *program)
{
    fprintf(stderr,
            "Usage: %s [-c CGROUP] [-f RULES_FILE] "
            "[-r PORTS:DIRECTION:DROP%%] [-i SECONDS] [-v]\n"
            "\n"
            "Rules can be repeated with -r or loaded from a file with -f.\n"
            "Rule file format: <ports> <direction> <drop%%>\n"
            "Directions: in, out, both. French aliases entrant/sortant are accepted.\n"
            "Examples:\n"
            "  %s -r 80,443:in:25 -r 53:out:10\n"
            "  %s -c /sys/fs/cgroup -f rules.conf\n",
            program,
            program,
            program);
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
    int opt;
    int err = 0;

    setvbuf(stdout, NULL, _IOLBF, 0);

    if (add_hardcoded_rules(&cfg) < 0)
        return 1;

    while ((opt = getopt(argc, argv, "c:f:r:i:vh")) != -1) {
        switch (opt) {
        case 'c':
            cfg.cgroup_path = optarg;
            break;
        case 'f':
            if (parse_rules_file(&cfg, optarg) < 0)
                return 1;
            break;
        case 'r':
            if (parse_rule_text(&cfg, optarg, "command-line", 1) < 0)
                return 1;
            break;
        case 'i':
            if (parse_interval(optarg, &cfg.stats_interval) < 0) {
                fprintf(stderr, "invalid stats interval '%s'\n", optarg);
                return 1;
            }
            break;
        case 'v':
            cfg.verbose = 1;
            break;
        case 'h':
            usage(argv[0]);
            return 0;
        default:
            usage(argv[0]);
            return 1;
        }
    }

    if (optind < argc)
        cfg.cgroup_path = argv[optind++];

    if (optind < argc) {
        if (parse_rules_file(&cfg, argv[optind++]) < 0)
            return 1;
    }

    if (optind < argc) {
        usage(argv[0]);
        return 1;
    }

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
