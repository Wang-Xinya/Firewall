#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../firewall_manager.h"

#define CHECK(condition, message) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__); \
            return EXIT_FAILURE; \
        } \
    } while (0)

int main(void)
{
    struct firewall_state state;
    struct firewall_state loaded;
    struct firewall_rule rule;
    struct firewall_rule equivalent;
    char directory[256];
    char path[300];
    char error[512] = "";
    unsigned char byte;
    int fd;

    snprintf(directory, sizeof(directory),
             "/tmp/firewall-manager-test-%ld", (long)getpid());
    snprintf(path, sizeof(path), "%s/rules.conf", directory);
    CHECK(mkdir(directory, 0700) == 0 || errno == EEXIST,
          "create private test directory");
    CHECK(setenv("FIREWALL_STATE_PATH", path, 1) == 0,
          "set test state path");
    unlink(path);

    firewall_state_init(&state);
    CHECK(state.default_action == FW_ACTION_ACCEPT,
          "new state uses blacklist default");

    memset(&rule, 0, sizeof(rule));
    rule.abi_version = FIREWALL_RULE_ABI_VERSION;
    rule.enabled = 1;
    rule.protocol = IPPROTO_TCP;
    rule.dst_port = htons(443);
    rule.action = FW_ACTION_DROP;
    CHECK(firewall_rule_validate(&rule, error, sizeof(error)) == 0,
          "valid TCP rule");

    equivalent = rule;
    equivalent.start_minute = 100;
    equivalent.end_minute = 200;
    equivalent.tz_offset_minutes = 480;
    CHECK(firewall_rule_same_match(&rule, &equivalent),
          "disabled time fields do not alter match identity");

    equivalent = rule;
    equivalent.action = FW_ACTION_ACCEPT;
    CHECK(firewall_rule_same_match(&rule, &equivalent),
          "action is not part of match identity");

    equivalent = rule;
    equivalent.protocol = IPPROTO_ICMP;
    CHECK(firewall_rule_validate(&equivalent, error, sizeof(error)) != 0,
          "ICMP rule with TCP port is rejected");

    state.rules[0] = rule;
    CHECK(firewall_state_save(&state, error, sizeof(error)) == 0,
          error);
    CHECK(firewall_state_load(&loaded, error, sizeof(error)) == 0,
          error);
    CHECK(loaded.default_action == state.default_action,
          "default action round trip");
    CHECK(memcmp(loaded.rules, state.rules, sizeof(state.rules)) == 0,
          "rule table round trip");

    loaded.rules[2] = rule;
    CHECK(firewall_state_save(&loaded, error, sizeof(error)) != 0,
          "gapped rule table is rejected");

    fd = open(path, O_RDWR);
    CHECK(fd >= 0, "open state for corruption test");
    CHECK(pread(fd, &byte, 1, 64) == 1, "read state byte");
    byte ^= 0x5aU;
    CHECK(pwrite(fd, &byte, 1, 64) == 1, "corrupt state byte");
    CHECK(close(fd) == 0, "close corrupted state");
    CHECK(firewall_state_load(&loaded, error, sizeof(error)) != 0,
          "checksum catches state corruption");

    unlink(path);
    rmdir(directory);
    printf("firewall_manager tests passed\n");
    return EXIT_SUCCESS;
}
