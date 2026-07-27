#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "firewall_manager.h"

static void usage(const char *program)
{
    printf("Firewall rule manager\n\n");
    printf("Usage:\n");
    printf("  sudo %s add [rule options]\n", program);
    printf("  sudo %s update INDEX [rule options]\n", program);
    printf("  sudo %s delete INDEX\n", program);
    printf("  sudo %s flush\n", program);
    printf("  sudo %s mode blacklist|whitelist\n", program);
    printf("  sudo %s restore\n", program);
    printf("       %s list\n\n", program);
    printf("Rule options (omitted match fields mean any):\n");
    printf("  -p any|ping|icmp|tcp|udp   Protocol\n");
    printf("  -x IPv4                    Source IPv4 address\n");
    printf("  -y IPv4                    Destination IPv4 address\n");
    printf("  -m PORT                    Source TCP/UDP port\n");
    printf("  -n PORT                    Destination TCP/UDP port\n");
    printf("  -s HH:MM -e HH:MM          Local-time interval\n");
    printf("  -z MINUTES                 UTC offset (default: local offset)\n");
    printf("  -i IFACE                   Output interface\n");
    printf("  -T TYPE -C CODE            ICMP type/code\n");
    printf("  -a accept|drop             Rule action (default: drop)\n\n");
    printf("blacklist: unmatched packets are accepted\n");
    printf("whitelist: unmatched packets are dropped\n");
    printf("restore: flushes the kernel table and reloads persisted state\n");
    printf("State file: %s (override with FIREWALL_STATE_PATH)\n",
           firewall_state_path());
}

static int parse_long_range(const char *text, long minimum, long maximum,
                            long *result)
{
    char *end = NULL;
    long value;

    errno = 0;
    value = strtol(text, &end, 10);
    if (errno || end == text || *end || value < minimum || value > maximum)
        return -1;
    *result = value;
    return 0;
}

static int parse_index(const char *text, unsigned int *index)
{
    long value;

    if (parse_long_range(text, 0, FIREWALL_MAX_RULES - 1, &value) != 0)
        return -1;
    *index = (unsigned int)value;
    return 0;
}

static int parse_port(const char *text, fw_u16 *port)
{
    long value;

    if (parse_long_range(text, 1, 65535, &value) != 0)
        return -1;
    *port = htons((unsigned short)value);
    return 0;
}

static int parse_u8(const char *text, fw_u8 *value)
{
    long parsed;

    if (parse_long_range(text, 0, 255, &parsed) != 0)
        return -1;
    *value = (fw_u8)parsed;
    return 0;
}

static int parse_time_value(const char *text, fw_u16 *minute)
{
    int hour;
    int value;
    char extra;

    if (sscanf(text, "%d:%d%c", &hour, &value, &extra) != 2 ||
        hour < 0 || hour > 23 || value < 0 || value > 59)
        return -1;
    *minute = (fw_u16)(hour * 60 + value);
    return 0;
}

static fw_s16 current_utc_offset_minutes(void)
{
    time_t now = time(NULL);
    struct tm local_time;

    if (now == (time_t)-1 || !localtime_r(&now, &local_time) ||
        local_time.tm_gmtoff < -24L * 60L * 60L ||
        local_time.tm_gmtoff > 24L * 60L * 60L)
        return 0;
    return (fw_s16)(local_time.tm_gmtoff / 60);
}

static int parse_rule(int argc, char **argv, int first,
                      struct firewall_rule *rule)
{
    int option;
    int have_start = 0;
    int have_end = 0;
    int have_src_port = 0;
    int have_dst_port = 0;
    int have_icmp_type = 0;
    int have_icmp_code = 0;
    int protocol_explicit = 0;
    char error[256];

    memset(rule, 0, sizeof(*rule));
    rule->abi_version = FIREWALL_RULE_ABI_VERSION;
    rule->enabled = 1;
    rule->action = FW_ACTION_DROP;
    rule->tz_offset_minutes = current_utc_offset_minutes();

    opterr = 0;
    optind = first;
    while ((option = getopt(argc, argv, "p:x:y:m:n:s:e:z:i:T:C:a:h")) != -1) {
        switch (option) {
        case 'p':
            protocol_explicit = 1;
            if (!strcmp(optarg, "any"))
                rule->protocol = 0;
            else if (!strcmp(optarg, "ping") || !strcmp(optarg, "icmp"))
                rule->protocol = IPPROTO_ICMP;
            else if (!strcmp(optarg, "tcp"))
                rule->protocol = IPPROTO_TCP;
            else if (!strcmp(optarg, "udp"))
                rule->protocol = IPPROTO_UDP;
            else {
                fprintf(stderr, "unknown protocol: %s\n", optarg);
                return -1;
            }
            break;
        case 'x':
            if (inet_pton(AF_INET, optarg, &rule->src_ip) != 1) {
                fprintf(stderr, "invalid source IPv4 address: %s\n", optarg);
                return -1;
            }
            break;
        case 'y':
            if (inet_pton(AF_INET, optarg, &rule->dst_ip) != 1) {
                fprintf(stderr, "invalid destination IPv4 address: %s\n", optarg);
                return -1;
            }
            break;
        case 'm':
            if (parse_port(optarg, &rule->src_port) != 0) {
                fprintf(stderr, "invalid source port: %s\n", optarg);
                return -1;
            }
            have_src_port = 1;
            break;
        case 'n':
            if (parse_port(optarg, &rule->dst_port) != 0) {
                fprintf(stderr, "invalid destination port: %s\n", optarg);
                return -1;
            }
            have_dst_port = 1;
            break;
        case 's':
            if (parse_time_value(optarg, &rule->start_minute) != 0) {
                fprintf(stderr, "invalid start time: %s\n", optarg);
                return -1;
            }
            have_start = 1;
            break;
        case 'e':
            if (parse_time_value(optarg, &rule->end_minute) != 0) {
                fprintf(stderr, "invalid end time: %s\n", optarg);
                return -1;
            }
            have_end = 1;
            break;
        case 'z': {
            long offset;
            if (parse_long_range(optarg, -1440, 1440, &offset) != 0) {
                fprintf(stderr, "invalid UTC offset: %s\n", optarg);
                return -1;
            }
            rule->tz_offset_minutes = (fw_s16)offset;
            break;
        }
        case 'i':
            if (!optarg[0] || strlen(optarg) >= sizeof(rule->out_iface)) {
                fprintf(stderr, "invalid or too-long interface: %s\n", optarg);
                return -1;
            }
            snprintf(rule->out_iface, sizeof(rule->out_iface), "%s", optarg);
            break;
        case 'T':
            if (parse_u8(optarg, &rule->icmp_type) != 0) {
                fprintf(stderr, "invalid ICMP type: %s\n", optarg);
                return -1;
            }
            rule->icmp_type_enabled = 1;
            have_icmp_type = 1;
            break;
        case 'C':
            if (parse_u8(optarg, &rule->icmp_code) != 0) {
                fprintf(stderr, "invalid ICMP code: %s\n", optarg);
                return -1;
            }
            rule->icmp_code_enabled = 1;
            have_icmp_code = 1;
            break;
        case 'a':
            if (!strcmp(optarg, "accept"))
                rule->action = FW_ACTION_ACCEPT;
            else if (!strcmp(optarg, "drop"))
                rule->action = FW_ACTION_DROP;
            else {
                fprintf(stderr, "invalid action: %s (use accept or drop)\n",
                        optarg);
                return -1;
            }
            break;
        case 'h':
            usage(argv[0]);
            return 1;
        default:
            fprintf(stderr, "invalid option or missing option argument\n");
            return -1;
        }
    }

    if (optind != argc) {
        fprintf(stderr, "unexpected argument: %s\n", argv[optind]);
        return -1;
    }
    if (have_start != have_end) {
        fprintf(stderr, "-s and -e must be specified together\n");
        return -1;
    }
    rule->time_enabled = have_start && have_end;
    if ((have_src_port || have_dst_port) &&
        (!protocol_explicit ||
         (rule->protocol != IPPROTO_TCP && rule->protocol != IPPROTO_UDP))) {
        fprintf(stderr, "ports require '-p tcp' or '-p udp'\n");
        return -1;
    }
    if ((have_icmp_type || have_icmp_code) &&
        (!protocol_explicit || rule->protocol != IPPROTO_ICMP)) {
        fprintf(stderr, "ICMP type/code require '-p icmp'\n");
        return -1;
    }
    if (firewall_rule_validate(rule, error, sizeof(error)) != 0) {
        fprintf(stderr, "invalid rule: %s\n", error);
        return -1;
    }
    return 0;
}

static const char *protocol_name(fw_u8 protocol)
{
    switch (protocol) {
    case IPPROTO_ICMP:
        return "icmp";
    case IPPROTO_TCP:
        return "tcp";
    case IPPROTO_UDP:
        return "udp";
    default:
        return "any";
    }
}

static void format_ip(fw_u32 address, char *buffer, size_t size)
{
    if (!address)
        snprintf(buffer, size, "any");
    else if (!inet_ntop(AF_INET, &address, buffer, (socklen_t)size))
        snprintf(buffer, size, "?");
}

static void print_state(const struct firewall_state *state)
{
    unsigned int i;
    unsigned int count = 0;

    printf("Mode: %s (default %s)\n",
           state->default_action == FW_ACTION_ACCEPT ?
           "blacklist" : "whitelist",
           state->default_action == FW_ACTION_ACCEPT ? "ACCEPT" : "DROP");
    printf("State: %s\n\n", firewall_state_path());
    printf("%-3s %-6s %-15s %-15s %-5s %-5s %-11s %-8s %-7s\n",
           "ID", "PROTO", "SOURCE", "DESTINATION", "SPORT", "DPORT",
           "TIME", "IFACE", "ACTION");

    for (i = 0; i < FIREWALL_MAX_RULES && state->rules[i].enabled; i++) {
        const struct firewall_rule *rule = &state->rules[i];
        char source[INET_ADDRSTRLEN];
        char destination[INET_ADDRSTRLEN];
        char time_range[32] = "any";
        char source_port[8] = "any";
        char destination_port[8] = "any";

        format_ip(rule->src_ip, source, sizeof(source));
        format_ip(rule->dst_ip, destination, sizeof(destination));
        if (rule->src_port)
            snprintf(source_port, sizeof(source_port), "%u",
                     (unsigned int)ntohs(rule->src_port));
        if (rule->dst_port)
            snprintf(destination_port, sizeof(destination_port), "%u",
                     (unsigned int)ntohs(rule->dst_port));
        if (rule->time_enabled)
            snprintf(time_range, sizeof(time_range), "%02u:%02u-%02u:%02u",
                     (unsigned int)rule->start_minute / 60U,
                     (unsigned int)rule->start_minute % 60U,
                     (unsigned int)rule->end_minute / 60U,
                     (unsigned int)rule->end_minute % 60U);

        printf("%-3u %-6s %-15s %-15s %-5s %-5s %-11s %-8s %-7s",
               i, protocol_name(rule->protocol), source, destination,
               source_port, destination_port, time_range,
               rule->out_iface[0] ? rule->out_iface : "any",
               rule->action == FW_ACTION_ACCEPT ? "ACCEPT" : "DROP");
        if (rule->icmp_type_enabled)
            printf(" icmp-type=%u", (unsigned int)rule->icmp_type);
        if (rule->icmp_code_enabled)
            printf(" icmp-code=%u", (unsigned int)rule->icmp_code);
        if (rule->time_enabled)
            printf(" utc-offset=%d", rule->tz_offset_minutes);
        putchar('\n');
        count++;
    }
    printf("\nRules: %u/%u\n", count, FIREWALL_MAX_RULES);
}

int main(int argc, char **argv)
{
    struct firewall_state state;
    struct firewall_rule rule;
    const char *command;
    char error[512] = "";
    unsigned int index;
    int parse_result;

    if (sizeof(struct firewall_rule) != FIREWALL_RULE_WIRE_SIZE ||
        sizeof(struct firewall_cmd_header) != FIREWALL_CMD_HEADER_WIRE_SIZE ||
        sizeof(struct firewall_sync_payload) != FIREWALL_SYNC_PAYLOAD_SIZE) {
        fprintf(stderr, "internal ABI size mismatch\n");
        return EXIT_FAILURE;
    }
    if (argc < 2) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    command = argv[1][0] == '-' ? "add" : argv[1];
    if (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help") ||
        !strcmp(command, "help")) {
        usage(argv[0]);
        return EXIT_SUCCESS;
    }
    if (strcmp(command, "list") && strcmp(command, "add") &&
        strcmp(command, "update") && strcmp(command, "delete") &&
        strcmp(command, "flush") && strcmp(command, "mode") &&
        strcmp(command, "restore")) {
        fprintf(stderr, "unknown command: %s\n\n", command);
        usage(argv[0]);
        return EXIT_FAILURE;
    }
    if (!strcmp(command, "list")) {
        if (argc != 2) {
            fprintf(stderr, "list takes no arguments\n");
            return EXIT_FAILURE;
        }
        if (firewall_state_load(&state, error, sizeof(error)) != 0) {
            fprintf(stderr, "cannot load local rule state: %s\n", error);
            return EXIT_FAILURE;
        }
        print_state(&state);
        return EXIT_SUCCESS;
    }
    if (!strcmp(command, "add")) {
        int first = argv[1][0] == '-' ? 1 : 2;
        int result;
        parse_result = parse_rule(argc, argv, first, &rule);
        if (parse_result != 0)
            return parse_result > 0 ? EXIT_SUCCESS : EXIT_FAILURE;
        if (firewall_manager_begin(&state, error, sizeof(error)) != 0) {
            fprintf(stderr, "cannot start manager transaction: %s\n", error);
            return EXIT_FAILURE;
        }
        result = firewall_manager_add(&state, &rule, error, sizeof(error));
        if (result < 0) {
            fprintf(stderr, "add failed: %s\n", error);
            return EXIT_FAILURE;
        }
        printf("Rule added at index %d and persisted.\n", result);
        return EXIT_SUCCESS;
    }
    if (!strcmp(command, "update")) {
        if (argc < 4 || parse_index(argv[2], &index) != 0) {
            fprintf(stderr, "usage: %s update INDEX [rule options]\n", argv[0]);
            return EXIT_FAILURE;
        }
        parse_result = parse_rule(argc, argv, 3, &rule);
        if (parse_result != 0)
            return parse_result > 0 ? EXIT_SUCCESS : EXIT_FAILURE;
        if (firewall_manager_begin(&state, error, sizeof(error)) != 0) {
            fprintf(stderr, "cannot start manager transaction: %s\n", error);
            return EXIT_FAILURE;
        }
        if (firewall_manager_update(&state, index, &rule,
                                    error, sizeof(error)) != 0) {
            fprintf(stderr, "update failed: %s\n", error);
            return EXIT_FAILURE;
        }
        printf("Rule %u updated and persisted.\n", index);
        return EXIT_SUCCESS;
    }
    if (!strcmp(command, "delete")) {
        if (argc != 3 || parse_index(argv[2], &index) != 0) {
            fprintf(stderr, "usage: %s delete INDEX\n", argv[0]);
            return EXIT_FAILURE;
        }
        if (firewall_manager_begin(&state, error, sizeof(error)) != 0) {
            fprintf(stderr, "cannot start manager transaction: %s\n", error);
            return EXIT_FAILURE;
        }
        if (firewall_manager_delete(&state, index, error, sizeof(error)) != 0) {
            fprintf(stderr, "delete failed: %s\n", error);
            return EXIT_FAILURE;
        }
        printf("Rule %u deleted; later rules were renumbered.\n", index);
        return EXIT_SUCCESS;
    }
    if (!strcmp(command, "flush")) {
        if (argc != 2) {
            fprintf(stderr, "flush takes no arguments\n");
            return EXIT_FAILURE;
        }
        if (firewall_manager_begin(&state, error, sizeof(error)) != 0) {
            fprintf(stderr, "cannot start manager transaction: %s\n", error);
            return EXIT_FAILURE;
        }
        if (firewall_manager_flush(&state, error, sizeof(error)) != 0) {
            fprintf(stderr, "flush failed: %s\n", error);
            return EXIT_FAILURE;
        }
        printf("All rules were removed from kernel and persistent state.\n");
        return EXIT_SUCCESS;
    }
    if (!strcmp(command, "mode")) {
        fw_u32 action;
        if (argc != 3) {
            fprintf(stderr, "usage: %s mode blacklist|whitelist\n", argv[0]);
            return EXIT_FAILURE;
        }
        if (!strcmp(argv[2], "blacklist") || !strcmp(argv[2], "accept"))
            action = FW_ACTION_ACCEPT;
        else if (!strcmp(argv[2], "whitelist") || !strcmp(argv[2], "drop"))
            action = FW_ACTION_DROP;
        else {
            fprintf(stderr, "unknown mode: %s\n", argv[2]);
            return EXIT_FAILURE;
        }
        if (firewall_manager_begin(&state, error, sizeof(error)) != 0) {
            fprintf(stderr, "cannot start manager transaction: %s\n", error);
            return EXIT_FAILURE;
        }
        if (firewall_manager_set_mode(&state, action,
                                      error, sizeof(error)) != 0) {
            fprintf(stderr, "mode change failed: %s\n", error);
            return EXIT_FAILURE;
        }
        printf("Mode set to %s (default %s).\n",
               action == FW_ACTION_ACCEPT ? "blacklist" : "whitelist",
               action == FW_ACTION_ACCEPT ? "ACCEPT" : "DROP");
        return EXIT_SUCCESS;
    }
    if (!strcmp(command, "restore")) {
        if (argc != 2) {
            fprintf(stderr, "restore takes no arguments\n");
            return EXIT_FAILURE;
        }
        if (firewall_manager_begin(&state, error, sizeof(error)) != 0) {
            fprintf(stderr, "restore failed: %s\n", error);
            return EXIT_FAILURE;
        }
        printf("Kernel rules and mode restored from %s.\n",
               firewall_state_path());
        return EXIT_SUCCESS;
    }

    fprintf(stderr, "unknown command: %s\n\n", command);
    usage(argv[0]);
    return EXIT_FAILURE;
}
