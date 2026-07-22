#ifndef FIREWALL_MANAGER_H
#define FIREWALL_MANAGER_H

#include <stddef.h>

#include "firewall_rule.h"

#define FIREWALL_DEFAULT_STATE_PATH "/etc/firewall/rules.conf"

struct firewall_state {
    fw_u32 default_action;
    struct firewall_rule rules[FIREWALL_MAX_RULES];
    int manager_lock_fd;
};

const char *firewall_state_path(void);
int firewall_manager_lock(char *error, size_t size);
int firewall_manager_begin(struct firewall_state *state,
                           char *error, size_t size);
void firewall_manager_end(struct firewall_state *state);
void firewall_state_init(struct firewall_state *state);
int firewall_state_load(struct firewall_state *state, char *error, size_t size);
int firewall_state_save(const struct firewall_state *state,
                        char *error, size_t size);

int firewall_rule_validate(const struct firewall_rule *rule,
                           char *error, size_t size);
int firewall_rule_same_match(const struct firewall_rule *left,
                             const struct firewall_rule *right);

int firewall_manager_add(struct firewall_state *state,
                         const struct firewall_rule *rule,
                         char *error, size_t size);
int firewall_manager_delete(struct firewall_state *state, unsigned int index,
                            char *error, size_t size);
int firewall_manager_update(struct firewall_state *state, unsigned int index,
                            const struct firewall_rule *rule,
                            char *error, size_t size);
int firewall_manager_flush(struct firewall_state *state,
                           char *error, size_t size);
int firewall_manager_set_mode(struct firewall_state *state, fw_u32 action,
                              char *error, size_t size);
int firewall_manager_restore(const struct firewall_state *state,
                             char *error, size_t size);

#endif
