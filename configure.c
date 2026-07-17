#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#include "firewall_rule.h"

static void usage(const char *program)
{
    printf("Disable filtering:\n");
    printf("  sudo %s\n\n", program);
    printf("Configure one DROP rule:\n");
    printf("  sudo %s [options]\n\n", program);
    printf("Options (omitted fields mean any):\n");
    printf("  -p any|ping|icmp|tcp|udp   Protocol\n");
    printf("  -x IPv4                    Source IPv4 address\n");
    printf("  -y IPv4                    Destination IPv4 address\n");
    printf("  -m PORT                    Source TCP/UDP port\n");
    printf("  -n PORT                    Destination TCP/UDP port\n");
    printf("  -s HH:MM                   Start of local-time interval\n");
    printf("  -e HH:MM                   End of local-time interval\n");
    printf("  -z MINUTES                 UTC offset, default: current local offset\n");
    printf("  -i IFACE                   Output interface, e.g. ens33\n");
    printf("  -T TYPE                    ICMP type, 0-255\n");
    printf("  -C CODE                    ICMP code, 0-255\n");
    printf("  -h                         Show this help\n\n");
    printf("A time interval may cross midnight, e.g. -s 23:00 -e 07:00.\n");
}

static int parse_long_range(const char *text, long min_value, long max_value,
                            long *result)
{
    char *end = NULL;
    long value;

    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
        value < min_value || value > max_value)
        return -1;

    *result = value;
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

static int parse_time(const char *text, fw_u16 *minute)
{
    int hour, min;
    char extra;

    if (sscanf(text, "%d:%d%c", &hour, &min, &extra) != 2 ||
        hour < 0 || hour > 23 || min < 0 || min > 59)
        return -1;

    *minute = (fw_u16)(hour * 60 + min);
    return 0;
}

static fw_s16 current_utc_offset_minutes(void)
{
    time_t now = time(NULL);
    struct tm local_tm;

    if (now == (time_t)-1 || localtime_r(&now, &local_tm) == NULL)
        return 0;

    if (local_tm.tm_gmtoff < -24L * 60L * 60L ||
        local_tm.tm_gmtoff > 24L * 60L * 60L)
        return 0;

    return (fw_s16)(local_tm.tm_gmtoff / 60);
}

static int ensure_device(void)
{
    struct stat st;

    if (stat(FIREWALL_DEVICE_PATH, &st) == 0) {
        if (!S_ISCHR(st.st_mode)) {
            fprintf(stderr, "%s exists but is not a character device\n",
                    FIREWALL_DEVICE_PATH);
            return -1;
        }
        return 0;
    }

    if (errno != ENOENT) {
        perror("stat /dev/controlinfo");
        return -1;
    }

    if (mknod(FIREWALL_DEVICE_PATH, S_IFCHR | 0600,
              makedev(FIREWALL_DEVICE_MAJOR, FIREWALL_DEVICE_MINOR)) != 0) {
        perror("mknod /dev/controlinfo");
        fprintf(stderr, "Load mod_firewall.ko first and run this program with sudo.\n");
        return -1;
    }

    return 0;
}

static int send_rule(const struct firewall_rule *rule, size_t length)
{
    int fd;
    ssize_t written;

    if (ensure_device() != 0)
        return -1;

    fd = open(FIREWALL_DEVICE_PATH, O_WRONLY);
    if (fd < 0) {
        perror("open /dev/controlinfo");
        return -1;
    }

    written = write(fd, rule, length);
    if (written < 0) {
        perror("write /dev/controlinfo");
        close(fd);
        return -1;
    }
    if ((size_t)written != length) {
        fprintf(stderr, "short write: expected %zu bytes, wrote %zd bytes\n",
                length, written);
        close(fd);
        return -1;
    }

    if (close(fd) != 0) {
        perror("close /dev/controlinfo");
        return -1;
    }

    return 0;
}

int main(int argc, char **argv)
{
    struct firewall_rule rule;
    int option;
    int have_start = 0, have_end = 0;
    int have_src_port = 0, have_dst_port = 0;
    int have_icmp_type = 0, have_icmp_code = 0;
    int protocol_explicit = 0;

    memset(&rule, 0, sizeof(rule));
    rule.abi_version = FIREWALL_RULE_ABI_VERSION;
    rule.enabled = 1;
    rule.tz_offset_minutes = current_utc_offset_minutes();

    if (sizeof(rule) != FIREWALL_RULE_WIRE_SIZE) {
        fprintf(stderr, "internal ABI error: firewall_rule is %zu bytes, expected %u\n",
                sizeof(rule), FIREWALL_RULE_WIRE_SIZE);
        return EXIT_FAILURE;
    }

    if (argc == 1) {
        memset(&rule, 0, sizeof(rule));
        rule.abi_version = FIREWALL_RULE_ABI_VERSION;
        rule.enabled = 0;
        return send_rule(&rule, sizeof(rule)) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    opterr = 0;
    while ((option = getopt(argc, argv, "p:x:y:m:n:s:e:z:i:T:C:h")) != -1) {
        switch (option) {
        case 'p':
            protocol_explicit = 1;
            if (strcmp(optarg, "any") == 0)
                rule.protocol = 0;
            else if (strcmp(optarg, "ping") == 0 || strcmp(optarg, "icmp") == 0)
                rule.protocol = IPPROTO_ICMP;
            else if (strcmp(optarg, "tcp") == 0)
                rule.protocol = IPPROTO_TCP;
            else if (strcmp(optarg, "udp") == 0)
                rule.protocol = IPPROTO_UDP;
            else {
                fprintf(stderr, "unknown protocol: %s\n", optarg);
                return EXIT_FAILURE;
            }
            break;
        case 'x':
            if (inet_pton(AF_INET, optarg, &rule.src_ip) != 1) {
                fprintf(stderr, "invalid source IPv4 address: %s\n", optarg);
                return EXIT_FAILURE;
            }
            break;
        case 'y':
            if (inet_pton(AF_INET, optarg, &rule.dst_ip) != 1) {
                fprintf(stderr, "invalid destination IPv4 address: %s\n", optarg);
                return EXIT_FAILURE;
            }
            break;
        case 'm':
            if (parse_port(optarg, &rule.src_port) != 0) {
                fprintf(stderr, "invalid source port: %s\n", optarg);
                return EXIT_FAILURE;
            }
            have_src_port = 1;
            break;
        case 'n':
            if (parse_port(optarg, &rule.dst_port) != 0) {
                fprintf(stderr, "invalid destination port: %s\n", optarg);
                return EXIT_FAILURE;
            }
            have_dst_port = 1;
            break;
        case 's':
            if (parse_time(optarg, &rule.start_minute) != 0) {
                fprintf(stderr, "invalid start time: %s (expected HH:MM)\n", optarg);
                return EXIT_FAILURE;
            }
            have_start = 1;
            break;
        case 'e':
            if (parse_time(optarg, &rule.end_minute) != 0) {
                fprintf(stderr, "invalid end time: %s (expected HH:MM)\n", optarg);
                return EXIT_FAILURE;
            }
            have_end = 1;
            break;
        case 'z': {
            long offset;
            if (parse_long_range(optarg, -1440, 1440, &offset) != 0) {
                fprintf(stderr, "invalid UTC offset in minutes: %s\n", optarg);
                return EXIT_FAILURE;
            }
            rule.tz_offset_minutes = (fw_s16)offset;
            break;
        }
        case 'i':
            if (optarg[0] == '\0' || strlen(optarg) >= sizeof(rule.out_iface)) {
                fprintf(stderr, "invalid or too-long interface name: %s\n", optarg);
                return EXIT_FAILURE;
            }
            snprintf(rule.out_iface, sizeof(rule.out_iface), "%s", optarg);
            break;
        case 'T':
            if (parse_u8(optarg, &rule.icmp_type) != 0) {
                fprintf(stderr, "invalid ICMP type: %s\n", optarg);
                return EXIT_FAILURE;
            }
            rule.icmp_type_enabled = 1;
            have_icmp_type = 1;
            break;
        case 'C':
            if (parse_u8(optarg, &rule.icmp_code) != 0) {
                fprintf(stderr, "invalid ICMP code: %s\n", optarg);
                return EXIT_FAILURE;
            }
            rule.icmp_code_enabled = 1;
            have_icmp_code = 1;
            break;
        case 'h':
            usage(argv[0]);
            return EXIT_SUCCESS;
        case '?':
        default:
            fprintf(stderr, "invalid option or missing option argument\n\n");
            usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (optind != argc) {
        fprintf(stderr, "unexpected argument: %s\n", argv[optind]);
        return EXIT_FAILURE;
    }

    if (have_start != have_end) {
        fprintf(stderr, "-s and -e must be specified together\n");
        return EXIT_FAILURE;
    }
    rule.time_enabled = have_start && have_end;

    if ((have_src_port || have_dst_port) &&
        (!protocol_explicit ||
         (rule.protocol != IPPROTO_TCP && rule.protocol != IPPROTO_UDP))) {
        fprintf(stderr, "TCP/UDP ports require '-p tcp' or '-p udp'\n");
        return EXIT_FAILURE;
    }

    if ((have_icmp_type || have_icmp_code) &&
        (!protocol_explicit || rule.protocol != IPPROTO_ICMP)) {
        fprintf(stderr, "ICMP type/code require '-p icmp' or '-p ping'\n");
        return EXIT_FAILURE;
    }

    if (rule.protocol == IPPROTO_ICMP && (have_src_port || have_dst_port)) {
        fprintf(stderr, "ICMP rules cannot contain TCP/UDP ports\n");
        return EXIT_FAILURE;
    }

    if ((rule.protocol == IPPROTO_TCP || rule.protocol == IPPROTO_UDP) &&
        (have_icmp_type || have_icmp_code)) {
        fprintf(stderr, "TCP/UDP rules cannot contain ICMP type/code\n");
        return EXIT_FAILURE;
    }

    return send_rule(&rule, sizeof(rule)) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
