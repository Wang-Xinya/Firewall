#define _GNU_SOURCE

#include "firewall_manager.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define STATE_FILE_VERSION 1U
#define STATE_MAGIC "FWSTATE"
#define COMMAND_BUFFER_SIZE \
    (FIREWALL_CMD_HEADER_WIRE_SIZE + FIREWALL_SYNC_PAYLOAD_SIZE)

struct state_file {
    char magic[8];
    fw_u32 version;
    fw_u32 default_action;
    fw_u32 rule_size;
    fw_u32 max_rules;
    fw_u32 checksum;
    fw_u32 reserved;
    struct firewall_rule rules[FIREWALL_MAX_RULES];
};

_Static_assert(sizeof(struct firewall_rule) == FIREWALL_RULE_WIRE_SIZE,
               "firewall_rule ABI size mismatch");
_Static_assert(sizeof(struct firewall_cmd_header) ==
               FIREWALL_CMD_HEADER_WIRE_SIZE,
               "firewall command ABI size mismatch");
_Static_assert(sizeof(struct firewall_sync_payload) ==
               FIREWALL_SYNC_PAYLOAD_SIZE,
               "firewall sync ABI size mismatch");

static void set_error(char *buffer, size_t size, const char *format, ...)
{
    va_list args;

    if (!buffer || size == 0)
        return;
    va_start(args, format);
    vsnprintf(buffer, size, format, args);
    va_end(args);
}

static int ensure_parent_directory(const char *path, char *error, size_t size);
static int sync_parent_directory(const char *path, char *error, size_t size);
static int validate_parent_directory(const char *path,
                                     char *error, size_t size);
static int validate_open_file(int fd, const char *path,
                              char *error, size_t size);

const char *firewall_state_path(void)
{
    const char *override = getenv("FIREWALL_STATE_PATH");

    return override && override[0] ? override : FIREWALL_DEFAULT_STATE_PATH;
}

static int validate_state_path(const char *path, char *error, size_t size)
{
    const char *override = getenv("FIREWALL_STATE_PATH");

    if (strstr(path, "/../") || !strcmp(path, "..") ||
        (strlen(path) >= 3 && !strcmp(path + strlen(path) - 3, "/.."))) {
        set_error(error, size, "state path must not contain '..'");
        return -1;
    }
    if (geteuid() == 0 && override && override[0] &&
        strcmp(path, FIREWALL_DEFAULT_STATE_PATH) != 0) {
        set_error(error, size,
                  "FIREWALL_STATE_PATH is disabled for privileged execution");
        return -1;
    }
    return 0;
}

void firewall_state_init(struct firewall_state *state)
{
    memset(state, 0, sizeof(*state));
    state->default_action = FW_ACTION_ACCEPT;
    state->manager_lock_fd = -1;
}

static uint32_t checksum_bytes(uint32_t hash, const void *data, size_t length)
{
    const unsigned char *bytes = data;
    size_t i;

    for (i = 0; i < length; i++) {
        hash ^= bytes[i];
        hash *= 16777619U;
    }
    return hash;
}

static uint32_t state_checksum(const struct state_file *file)
{
    uint32_t hash = 2166136261U;

    hash = checksum_bytes(hash, &file->default_action,
                          sizeof(file->default_action));
    return checksum_bytes(hash, file->rules, sizeof(file->rules));
}

static int read_full(int fd, void *buffer, size_t length)
{
    unsigned char *position = buffer;

    while (length > 0) {
        ssize_t amount = read(fd, position, length);
        if (amount == 0) {
            errno = EIO;
            return -1;
        }
        if (amount < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        position += amount;
        length -= (size_t)amount;
    }
    return 0;
}

int firewall_manager_lock(char *error, size_t size)
{
    const char *path = firewall_state_path();
    char lock_path[4096];
    int fd;

    if (validate_state_path(path, error, size) != 0)
        return -1;
    if (ensure_parent_directory(path, error, size) != 0)
        return -1;
    if (validate_parent_directory(path, error, size) != 0)
        return -1;
    if (snprintf(lock_path, sizeof(lock_path), "%s.lock", path) >=
        (int)sizeof(lock_path)) {
        set_error(error, size, "state path is too long");
        return -1;
    }

    fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        set_error(error, size, "cannot open lock %s: %s",
                  lock_path, strerror(errno));
        return -1;
    }
    if (validate_open_file(fd, lock_path, error, size) != 0) {
        close(fd);
        return -1;
    }
    while (flock(fd, LOCK_EX) != 0) {
        if (errno == EINTR)
            continue;
        set_error(error, size, "cannot lock %s: %s",
                  lock_path, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static int write_full(int fd, const void *buffer, size_t length)
{
    const unsigned char *position = buffer;

    while (length > 0) {
        ssize_t amount = write(fd, position, length);
        if (amount < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (amount == 0) {
            errno = EIO;
            return -1;
        }
        position += amount;
        length -= (size_t)amount;
    }
    return 0;
}

static int ensure_parent_directory(const char *path, char *error, size_t size)
{
    char directory[4096];
    char *slash;
    char *position;

    if (strlen(path) >= sizeof(directory)) {
        set_error(error, size, "state path is too long");
        return -1;
    }

    strcpy(directory, path);
    slash = strrchr(directory, '/');
    if (!slash || slash == directory)
        return 0;
    *slash = '\0';

    for (position = directory + 1; *position; position++) {
        int created;

        if (*position != '/')
            continue;
        *position = '\0';
        created = mkdir(directory, 0700) == 0;
        if (!created && errno != EEXIST) {
            set_error(error, size, "cannot create %s: %s",
                      directory, strerror(errno));
            return -1;
        }
        if (created &&
            sync_parent_directory(directory, error, size) != 0)
            return -1;
        *position = '/';
    }

    if (mkdir(directory, 0700) == 0) {
        if (sync_parent_directory(directory, error, size) != 0)
            return -1;
    } else if (errno != EEXIST) {
        set_error(error, size, "cannot create %s: %s",
                  directory, strerror(errno));
        return -1;
    }
    return 0;
}

static int validate_parent_directory(const char *path,
                                     char *error, size_t size)
{
    char directory[4096];
    char *slash;
    struct stat status;

    if (strlen(path) >= sizeof(directory)) {
        set_error(error, size, "state path is too long");
        return -1;
    }
    strcpy(directory, path);
    slash = strrchr(directory, '/');
    if (!slash)
        strcpy(directory, ".");
    else if (slash == directory)
        directory[1] = '\0';
    else
        *slash = '\0';

    if (lstat(directory, &status) != 0) {
        set_error(error, size, "cannot inspect state directory %s: %s",
                  directory, strerror(errno));
        return -1;
    }
    if (!S_ISDIR(status.st_mode) || S_ISLNK(status.st_mode)) {
        set_error(error, size, "state directory %s is not a real directory",
                  directory);
        return -1;
    }
    /*
     * Accept either a private directory owned by the caller, or a sticky
     * directory such as /tmp (mode 1777) where unlink of others' files is
     * still restricted.
     */
    if ((status.st_mode & S_ISVTX) == 0 &&
        (status.st_uid != geteuid() || (status.st_mode & 0022) != 0)) {
        set_error(error, size,
                  "state directory %s must be owned by uid %ld and not "
                  "group/other-writable (or be sticky like /tmp)",
                  directory, (long)geteuid());
        return -1;
    }
    return 0;
}

static int validate_open_file(int fd, const char *path,
                              char *error, size_t size)
{
    struct stat status;

    if (fstat(fd, &status) != 0) {
        set_error(error, size, "cannot inspect %s: %s",
                  path, strerror(errno));
        return -1;
    }
    if (!S_ISREG(status.st_mode)) {
        set_error(error, size, "%s is not a regular file", path);
        return -1;
    }
    if (status.st_uid != geteuid() || (status.st_mode & 0022) != 0) {
        set_error(error, size,
                  "%s must be owned by uid %ld and not group/other-writable",
                  path, (long)geteuid());
        return -1;
    }
    return 0;
}

static int sync_parent_directory(const char *path, char *error, size_t size)
{
    char directory[4096];
    char *slash;
    int fd;

    if (strlen(path) >= sizeof(directory)) {
        set_error(error, size, "state path is too long");
        return -1;
    }
    strcpy(directory, path);
    slash = strrchr(directory, '/');
    if (!slash)
        strcpy(directory, ".");
    else if (slash == directory)
        directory[1] = '\0';
    else
        *slash = '\0';

    fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        set_error(error, size, "cannot open state directory %s: %s",
                  directory, strerror(errno));
        return -1;
    }
    if (fsync(fd) != 0) {
        int saved_errno = errno;

        close(fd);
        set_error(error, size, "cannot sync state directory %s: %s",
                  directory, strerror(saved_errno));
        return -1;
    }
    if (close(fd) != 0) {
        set_error(error, size, "cannot close state directory %s: %s",
                  directory, strerror(errno));
        return -1;
    }
    return 0;
}

int firewall_rule_same_match(const struct firewall_rule *left,
                             const struct firewall_rule *right)
{
    return left->protocol == right->protocol &&
           left->time_enabled == right->time_enabled &&
           left->icmp_type_enabled == right->icmp_type_enabled &&
           left->src_ip == right->src_ip &&
           left->dst_ip == right->dst_ip &&
           left->src_port == right->src_port &&
           left->dst_port == right->dst_port &&
           (!left->time_enabled ||
            (left->start_minute == right->start_minute &&
             left->end_minute == right->end_minute &&
             left->tz_offset_minutes == right->tz_offset_minutes)) &&
           left->icmp_code_enabled == right->icmp_code_enabled &&
           (!left->icmp_type_enabled ||
            left->icmp_type == right->icmp_type) &&
           (!left->icmp_code_enabled ||
            left->icmp_code == right->icmp_code) &&
           strncmp(left->out_iface, right->out_iface,
                   FIREWALL_IFACE_LEN) == 0;
}

int firewall_rule_validate(const struct firewall_rule *rule,
                           char *error, size_t size)
{
    if (rule->abi_version != FIREWALL_RULE_ABI_VERSION) {
        set_error(error, size, "rule ABI version is invalid");
        return -1;
    }
    if (rule->enabled != 1) {
        set_error(error, size, "rule must be enabled");
        return -1;
    }
    if (rule->protocol != 0 && rule->protocol != IPPROTO_ICMP &&
        rule->protocol != IPPROTO_TCP && rule->protocol != IPPROTO_UDP) {
        set_error(error, size, "protocol is invalid");
        return -1;
    }
    if (rule->time_enabled > 1 || rule->icmp_type_enabled > 1 ||
        rule->icmp_code_enabled > 1) {
        set_error(error, size, "rule enable flag is invalid");
        return -1;
    }
    if (rule->start_minute > 1439 || rule->end_minute > 1439) {
        set_error(error, size, "time must be between 00:00 and 23:59");
        return -1;
    }
    if (rule->tz_offset_minutes < -1440 ||
        rule->tz_offset_minutes > 1440) {
        set_error(error, size, "UTC offset is outside -1440..1440");
        return -1;
    }
    if ((rule->src_port || rule->dst_port) &&
        rule->protocol != IPPROTO_TCP && rule->protocol != IPPROTO_UDP) {
        set_error(error, size, "ports require TCP or UDP");
        return -1;
    }
    if ((rule->icmp_type_enabled || rule->icmp_code_enabled) &&
        rule->protocol != IPPROTO_ICMP) {
        set_error(error, size, "ICMP type/code require ICMP");
        return -1;
    }
    if (rule->action != FW_ACTION_ACCEPT &&
        rule->action != FW_ACTION_DROP) {
        set_error(error, size, "action must be accept or drop");
        return -1;
    }
    if (rule->reserved[0] || rule->reserved[1]) {
        set_error(error, size, "reserved rule bytes must be zero");
        return -1;
    }
    if (!memchr(rule->out_iface, '\0', FIREWALL_IFACE_LEN)) {
        set_error(error, size, "interface name is not terminated");
        return -1;
    }
    return 0;
}

static int state_validate(const struct firewall_state *state,
                          char *error, size_t size)
{
    int found_empty = 0;
    unsigned int i;
    unsigned int j;

    if (state->default_action != FW_ACTION_ACCEPT &&
        state->default_action != FW_ACTION_DROP) {
        set_error(error, size, "persisted default action is invalid");
        return -1;
    }

    for (i = 0; i < FIREWALL_MAX_RULES; i++) {
        if (!state->rules[i].enabled) {
            found_empty = 1;
            continue;
        }
        if (found_empty) {
            set_error(error, size,
                      "persisted rule table has a gap before index %u", i);
            return -1;
        }
        if (firewall_rule_validate(&state->rules[i], error, size) != 0) {
            char detail[256];
            snprintf(detail, sizeof(detail), "%s", error ? error : "invalid");
            set_error(error, size, "persisted rule %u is invalid: %s",
                      i, detail);
            return -1;
        }
        for (j = i + 1; j < FIREWALL_MAX_RULES; j++) {
            if (!state->rules[j].enabled ||
                !firewall_rule_same_match(&state->rules[i], &state->rules[j]))
                continue;
            set_error(error, size,
                      state->rules[i].action == state->rules[j].action ?
                      "persisted rules %u and %u are duplicates" :
                      "persisted rules %u and %u have conflicting actions",
                      i, j);
            return -1;
        }
    }
    return 0;
}

int firewall_state_load(struct firewall_state *state, char *error, size_t size)
{
    const char *path = firewall_state_path();
    struct state_file file;
    unsigned char extra;
    int fd;
    ssize_t trailing;

    firewall_state_init(state);
    if (validate_state_path(path, error, size) != 0)
        return -1;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT)
            return 0;
        set_error(error, size, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    if (validate_open_file(fd, path, error, size) != 0) {
        close(fd);
        return -1;
    }

    if (read_full(fd, &file, sizeof(file)) != 0) {
        set_error(error, size, "%s is truncated", path);
        close(fd);
        return -1;
    }
    do {
        trailing = read(fd, &extra, 1);
    } while (trailing < 0 && errno == EINTR);
    if (trailing != 0) {
        set_error(error, size, "%s is truncated or has trailing data", path);
        close(fd);
        return -1;
    }
    if (close(fd) != 0) {
        set_error(error, size, "cannot close %s: %s", path, strerror(errno));
        return -1;
    }

    if (memcmp(file.magic, STATE_MAGIC, sizeof(file.magic)) != 0 ||
        file.version != STATE_FILE_VERSION ||
        file.rule_size != FIREWALL_RULE_WIRE_SIZE ||
        file.max_rules != FIREWALL_MAX_RULES ||
        file.reserved != 0) {
        set_error(error, size, "%s has an incompatible format", path);
        return -1;
    }
    if (file.checksum != state_checksum(&file)) {
        set_error(error, size, "%s failed its integrity check", path);
        return -1;
    }

    state->default_action = file.default_action;
    memcpy(state->rules, file.rules, sizeof(state->rules));
    return state_validate(state, error, size);
}

int firewall_state_save(const struct firewall_state *state,
                        char *error, size_t size)
{
    const char *path = firewall_state_path();
    struct state_file file;
    char temporary[4096];
    int fd = -1;
    int saved_errno;

    if (state_validate(state, error, size) != 0)
        return -1;
    if (validate_state_path(path, error, size) != 0)
        return -1;
    if (ensure_parent_directory(path, error, size) != 0)
        return -1;
    if (validate_parent_directory(path, error, size) != 0)
        return -1;
    if (snprintf(temporary, sizeof(temporary), "%s.tmp.XXXXXX", path) >=
        (int)sizeof(temporary)) {
        set_error(error, size, "state path is too long");
        return -1;
    }

    memset(&file, 0, sizeof(file));
    memcpy(file.magic, STATE_MAGIC, sizeof(file.magic));
    file.version = STATE_FILE_VERSION;
    file.default_action = state->default_action;
    file.rule_size = FIREWALL_RULE_WIRE_SIZE;
    file.max_rules = FIREWALL_MAX_RULES;
    memcpy(file.rules, state->rules, sizeof(file.rules));
    file.checksum = state_checksum(&file);

    fd = mkstemp(temporary);
    if (fd < 0) {
        set_error(error, size, "cannot create %s: %s",
                  temporary, strerror(errno));
        return -1;
    }
    if (fchmod(fd, 0600) != 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        saved_errno = errno;
        close(fd);
        unlink(temporary);
        set_error(error, size, "cannot secure %s: %s",
                  temporary, strerror(saved_errno));
        return -1;
    }
    if (write_full(fd, &file, sizeof(file)) != 0 || fsync(fd) != 0 ||
        close(fd) != 0) {
        saved_errno = errno;
        if (fd >= 0)
            close(fd);
        unlink(temporary);
        set_error(error, size, "cannot write %s: %s",
                  temporary, strerror(saved_errno));
        return -1;
    }
    fd = -1;
    if (rename(temporary, path) != 0) {
        saved_errno = errno;
        unlink(temporary);
        set_error(error, size, "cannot replace %s: %s",
                  path, strerror(saved_errno));
        return -1;
    }
    return sync_parent_directory(path, error, size);
}

static int ensure_device(char *error, size_t size)
{
    struct stat status;

    if (stat(FIREWALL_DEVICE_PATH, &status) == 0) {
        if (!S_ISCHR(status.st_mode)) {
            set_error(error, size, "%s is not a character device",
                      FIREWALL_DEVICE_PATH);
            return -1;
        }
        return 0;
    }
    if (errno != ENOENT) {
        set_error(error, size, "cannot stat %s: %s",
                  FIREWALL_DEVICE_PATH, strerror(errno));
        return -1;
    }
    if (mknod(FIREWALL_DEVICE_PATH, S_IFCHR | 0600,
              makedev(FIREWALL_DEVICE_MAJOR, FIREWALL_DEVICE_MINOR)) != 0) {
        set_error(error, size, "cannot create %s: %s; load the module and run as root",
                  FIREWALL_DEVICE_PATH, strerror(errno));
        return -1;
    }
    return 0;
}

static int send_command(fw_u32 command, const void *payload,
                        fw_u32 payload_size, char *error, size_t size)
{
    unsigned char buffer[COMMAND_BUFFER_SIZE];
    struct firewall_cmd_header header;
    size_t total;
    ssize_t written;
    int fd;

    if (payload_size > FIREWALL_SYNC_PAYLOAD_SIZE) {
        set_error(error, size, "internal command payload is too large");
        return -1;
    }
    if (ensure_device(error, size) != 0)
        return -1;

    memset(&header, 0, sizeof(header));
    header.abi_version = FIREWALL_CMD_ABI_VERSION;
    header.command = command;
    header.data_length = payload_size;
    memcpy(buffer, &header, sizeof(header));
    if (payload_size)
        memcpy(buffer + sizeof(header), payload, payload_size);
    total = sizeof(header) + payload_size;

    fd = open(FIREWALL_DEVICE_PATH, O_WRONLY);
    if (fd < 0) {
        set_error(error, size, "cannot open %s: %s; is the module loaded?",
                  FIREWALL_DEVICE_PATH, strerror(errno));
        return -1;
    }
    do {
        written = write(fd, buffer, total);
    } while (written < 0 && errno == EINTR);
    if (written < 0) {
        set_error(error, size, "kernel rejected command 0x%x: %s",
                  command, strerror(errno));
        close(fd);
        return -1;
    }
    if ((size_t)written != total) {
        set_error(error, size, "short device write: expected %zu, got %zd",
                  total, written);
        close(fd);
        return -1;
    }
    if (close(fd) != 0) {
        set_error(error, size, "cannot close %s: %s",
                  FIREWALL_DEVICE_PATH, strerror(errno));
        return -1;
    }
    return 0;
}

static int find_conflict(const struct firewall_state *state,
                         const struct firewall_rule *rule,
                         int ignored_index, char *error, size_t size)
{
    unsigned int i;

    for (i = 0; i < FIREWALL_MAX_RULES; i++) {
        if ((int)i == ignored_index || !state->rules[i].enabled ||
            !firewall_rule_same_match(&state->rules[i], rule))
            continue;
        set_error(error, size,
                  state->rules[i].action == rule->action ?
                  "rule duplicates existing rule at index %u" :
                  "rule conflicts with opposite action at index %u", i);
        return -1;
    }
    return 0;
}

static int restore_kernel_only(const struct firewall_state *state,
                               char *error, size_t size);

static void rollback_after_save_failure(const struct firewall_state *old_state,
                                        const char *original,
                                        char *error, size_t size)
{
    char file_error[256] = "";
    char kernel_error[256] = "";
    int file_failed;
    int kernel_failed;

    file_failed = firewall_state_save(old_state, file_error,
                                      sizeof(file_error)) != 0;
    kernel_failed = restore_kernel_only(old_state, kernel_error,
                                        sizeof(kernel_error)) != 0;
    if (file_failed && kernel_failed)
        set_error(error, size, "%s; file rollback failed: %s; "
                  "kernel rollback failed: %s",
                  original, file_error, kernel_error);
    else if (file_failed)
        set_error(error, size, "%s; file rollback failed: %s",
                  original, file_error);
    else if (kernel_failed)
        set_error(error, size, "%s; kernel rollback failed: %s",
                  original, kernel_error);
    else
        set_error(error, size, "%s; old state was restored", original);
}

static int require_transaction(const struct firewall_state *state,
                               char *error, size_t size)
{
    if (state->manager_lock_fd >= 0)
        return 0;
    set_error(error, size,
              "manager transaction is not active; call firewall_manager_begin");
    return -1;
}

int firewall_manager_add(struct firewall_state *state,
                         const struct firewall_rule *input,
                         char *error, size_t size)
{
    struct firewall_state candidate = *state;
    struct firewall_rule rule = *input;
    char save_error[256];
    char command_error[256];
    unsigned int index;

    if (require_transaction(state, error, size) != 0)
        return -1;
    rule.enabled = 1;
    memset(rule.reserved, 0, sizeof(rule.reserved));
    rule.out_iface[FIREWALL_IFACE_LEN - 1] = '\0';
    if (firewall_rule_validate(&rule, error, size) != 0 ||
        find_conflict(state, &rule, -1, error, size) != 0)
        return -1;

    for (index = 0; index < FIREWALL_MAX_RULES; index++)
        if (!state->rules[index].enabled)
            break;
    if (index == FIREWALL_MAX_RULES) {
        set_error(error, size, "rule table is full (maximum %u)",
                  FIREWALL_MAX_RULES);
        return -1;
    }

    candidate.rules[index] = rule;
    if (firewall_state_save(&candidate, save_error, sizeof(save_error)) != 0) {
        rollback_after_save_failure(state, save_error, error, size);
        return -1;
    }
    if (send_command(FIREWALL_CMD_ADD_RULE, &rule, sizeof(rule),
                     command_error, sizeof(command_error)) != 0) {
        rollback_after_save_failure(state, command_error, error, size);
        return -1;
    }
    *state = candidate;
    return (int)index;
}

int firewall_manager_delete(struct firewall_state *state, unsigned int index,
                            char *error, size_t size)
{
    struct firewall_state candidate = *state;
    struct firewall_rule old_rule;
    char save_error[256];
    char command_error[256];

    if (require_transaction(state, error, size) != 0)
        return -1;
    if (index >= FIREWALL_MAX_RULES || !state->rules[index].enabled) {
        set_error(error, size, "no enabled rule at index %u", index);
        return -1;
    }
    old_rule = state->rules[index];
    if (index + 1 < FIREWALL_MAX_RULES) {
        memmove(&candidate.rules[index], &candidate.rules[index + 1],
                (FIREWALL_MAX_RULES - index - 1) *
                sizeof(candidate.rules[0]));
    }
    memset(&candidate.rules[FIREWALL_MAX_RULES - 1], 0,
           sizeof(candidate.rules[FIREWALL_MAX_RULES - 1]));
    if (firewall_state_save(&candidate, save_error, sizeof(save_error)) != 0) {
        rollback_after_save_failure(state, save_error, error, size);
        return -1;
    }
    if (send_command(FIREWALL_CMD_DEL_RULE, &old_rule, sizeof(old_rule),
                     command_error, sizeof(command_error)) != 0) {
        rollback_after_save_failure(state, command_error, error, size);
        return -1;
    }
    *state = candidate;
    return 0;
}

int firewall_manager_update(struct firewall_state *state, unsigned int index,
                            const struct firewall_rule *input,
                            char *error, size_t size)
{
    struct firewall_state candidate = *state;
    struct firewall_rule rules[2];
    char save_error[256];
    char command_error[256];

    if (require_transaction(state, error, size) != 0)
        return -1;
    if (index >= FIREWALL_MAX_RULES || !state->rules[index].enabled) {
        set_error(error, size, "no enabled rule at index %u", index);
        return -1;
    }
    rules[0] = state->rules[index];
    rules[1] = *input;
    rules[1].enabled = 1;
    memset(rules[1].reserved, 0, sizeof(rules[1].reserved));
    rules[1].out_iface[FIREWALL_IFACE_LEN - 1] = '\0';
    if (firewall_rule_validate(&rules[1], error, size) != 0 ||
        find_conflict(state, &rules[1], (int)index, error, size) != 0)
        return -1;

    candidate.rules[index] = rules[1];
    if (firewall_state_save(&candidate, save_error, sizeof(save_error)) != 0) {
        rollback_after_save_failure(state, save_error, error, size);
        return -1;
    }
    if (send_command(FIREWALL_CMD_UPDATE_RULE, rules, sizeof(rules),
                     command_error, sizeof(command_error)) != 0) {
        rollback_after_save_failure(state, command_error, error, size);
        return -1;
    }
    *state = candidate;
    return 0;
}

static int restore_kernel_only(const struct firewall_state *state,
                               char *error, size_t size)
{
    struct firewall_sync_payload payload;
    unsigned int i;

    memset(&payload, 0, sizeof(payload));
    payload.default_action = state->default_action;
    for (i = 0; i < FIREWALL_MAX_RULES && state->rules[i].enabled; i++)
        payload.rules[i] = state->rules[i];
    payload.rule_count = i;
    return send_command(FIREWALL_CMD_SYNC_STATE, &payload, sizeof(payload),
                        error, size);
}

int firewall_manager_begin(struct firewall_state *state,
                           char *error, size_t size)
{
    struct firewall_state loaded;
    int lock_fd;

    lock_fd = firewall_manager_lock(error, size);
    if (lock_fd < 0)
        return -1;
    if (firewall_state_load(&loaded, error, size) != 0) {
        close(lock_fd);
        return -1;
    }
    loaded.manager_lock_fd = lock_fd;
    if (restore_kernel_only(&loaded, error, size) != 0) {
        close(lock_fd);
        return -1;
    }
    *state = loaded;
    return 0;
}

void firewall_manager_end(struct firewall_state *state)
{
    if (state && state->manager_lock_fd >= 0) {
        close(state->manager_lock_fd);
        state->manager_lock_fd = -1;
    }
}

int firewall_manager_flush(struct firewall_state *state,
                           char *error, size_t size)
{
    struct firewall_state candidate = *state;
    char save_error[256];
    char command_error[256];

    if (require_transaction(state, error, size) != 0)
        return -1;
    memset(candidate.rules, 0, sizeof(candidate.rules));
    if (firewall_state_save(&candidate, save_error, sizeof(save_error)) != 0) {
        rollback_after_save_failure(state, save_error, error, size);
        return -1;
    }
    if (send_command(FIREWALL_CMD_FLUSH_RULES, NULL, 0,
                     command_error, sizeof(command_error)) != 0) {
        rollback_after_save_failure(state, command_error, error, size);
        return -1;
    }
    *state = candidate;
    return 0;
}

int firewall_manager_set_mode(struct firewall_state *state, fw_u32 action,
                              char *error, size_t size)
{
    struct firewall_state candidate = *state;
    char save_error[256];
    char command_error[256];

    if (require_transaction(state, error, size) != 0)
        return -1;
    if (action != FW_ACTION_ACCEPT && action != FW_ACTION_DROP) {
        set_error(error, size, "default action must be accept or drop");
        return -1;
    }
    candidate.default_action = action;
    if (firewall_state_save(&candidate, save_error, sizeof(save_error)) != 0) {
        rollback_after_save_failure(state, save_error, error, size);
        return -1;
    }
    if (send_command(FIREWALL_CMD_SET_MODE, &action, sizeof(action),
                     command_error, sizeof(command_error)) != 0) {
        rollback_after_save_failure(state, command_error, error, size);
        return -1;
    }
    *state = candidate;
    return 0;
}

int firewall_manager_restore(const struct firewall_state *state,
                             char *error, size_t size)
{
    if (require_transaction(state, error, size) != 0)
        return -1;
    if (state_validate(state, error, size) != 0)
        return -1;
    return restore_kernel_only(state, error, size);
}
