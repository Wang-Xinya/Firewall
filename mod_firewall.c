#include <linux/errno.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/icmp.h>
#include <linux/if.h>
#include <linux/init.h>
#include <linux/ip.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/rwlock.h>
#include <linux/slab.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/udp.h>
#include <net/net_namespace.h>

#include "firewall_rule.h"

#define IPV4_FRAGMENT_OFFSET_MASK 0x1FFFU

struct packet_info {
    __u8 protocol;
    __be32 src_ip;
    __be32 dst_ip;
    __be16 src_port;
    __be16 dst_port;
    __u8 icmp_type;
    __u8 icmp_code;
    bool has_transport_header;
    bool fragment_nonfirst;
    char out_iface[FIREWALL_IFACE_LEN];
};

static struct firewall_rule rule_table[FIREWALL_MAX_RULES];
static unsigned int default_action = NF_ACCEPT;   // 默认策略（黑白名单切换点）
static DEFINE_RWLOCK(rule_lock);                  // 锁 保护规则表

static struct nf_hook_ops firewall_hook;

static bool log_accept;
module_param(log_accept, bool, 0644);
MODULE_PARM_DESC(log_accept, "Log accepted packets while a rule is enabled");

static unsigned int local_minute(const struct firewall_rule *rule)
{
    s64 seconds;
    s64 in_day;

    seconds = (s64)ktime_get_real_seconds() +
              (s64)rule->tz_offset_minutes * 60;
    in_day = seconds % 86400;
    if (in_day < 0)
        in_day += 86400;

    return (unsigned int)(in_day / 60);
}

static bool time_matches(const struct firewall_rule *rule,
                         unsigned int minute)
{
    if (!rule->time_enabled)
        return true;

    if (rule->start_minute <= rule->end_minute)
        return minute >= rule->start_minute && minute <= rule->end_minute;

    return minute >= rule->start_minute || minute <= rule->end_minute;
}

static bool parse_packet(struct sk_buff *skb,
                         const struct nf_hook_state *state,
                         struct packet_info *packet)
{
    struct iphdr *ip;
    unsigned int ip_header_length;
    unsigned int fragment_offset;

    struct tcphdr tcp_buffer;
    struct udphdr udp_buffer;
    struct icmphdr icmp_buffer;
    const struct tcphdr *tcp;
    const struct udphdr *udp;
    const struct icmphdr *icmp;

    memset(packet, 0, sizeof(*packet));

    if (!skb || !pskb_may_pull(skb, sizeof(struct iphdr)))
        return false;

    ip = ip_hdr(skb);
    if (!ip || ip->version != 4 || ip->ihl < 5)
        return false;

    ip_header_length = ip->ihl * 4U;
    if (!pskb_may_pull(skb, ip_header_length))
        return false;

    ip = ip_hdr(skb);
    packet->protocol = ip->protocol;
    packet->src_ip = ip->saddr;
    packet->dst_ip = ip->daddr;

    if (state && state->out)
        strscpy(packet->out_iface, state->out->name,
                sizeof(packet->out_iface));

    fragment_offset = ntohs(ip->frag_off) & IPV4_FRAGMENT_OFFSET_MASK;
    packet->fragment_nonfirst = fragment_offset != 0;
    if (packet->fragment_nonfirst)
        return true;

    switch (ip->protocol) {
    case IPPROTO_TCP:
        tcp = skb_header_pointer(skb, ip_header_length,
                                 sizeof(tcp_buffer), &tcp_buffer);
        if (!tcp)
            return true;
        packet->src_port = tcp->source;
        packet->dst_port = tcp->dest;
        packet->has_transport_header = true;
        break;
    case IPPROTO_UDP:
        udp = skb_header_pointer(skb, ip_header_length,
                                 sizeof(udp_buffer), &udp_buffer);
        if (!udp)
            return true;
        packet->src_port = udp->source;
        packet->dst_port = udp->dest;
        packet->has_transport_header = true;
        break;
    case IPPROTO_ICMP:
        icmp = skb_header_pointer(skb, ip_header_length,
                                  sizeof(icmp_buffer), &icmp_buffer);
        if (!icmp)
            return true;
        packet->icmp_type = icmp->type;
        packet->icmp_code = icmp->code;
        packet->has_transport_header = true;
        break;
    default:
        break;
    }

    return true;
}

static bool rule_matches(const struct firewall_rule *rule,
                         const struct packet_info *packet,
                         unsigned int minute)
{
    if (!rule->enabled)
        return false;

    if (rule->protocol != 0 && rule->protocol != packet->protocol)
        return false;

    if (rule->src_ip != 0 && rule->src_ip != packet->src_ip)
        return false;

    if (rule->dst_ip != 0 && rule->dst_ip != packet->dst_ip)
        return false;

    if (!time_matches(rule, minute))
        return false;

    if (rule->out_iface[0] != '\0' &&
        strncmp(rule->out_iface, packet->out_iface,
                FIREWALL_IFACE_LEN) != 0)
        return false;

    if (rule->src_port != 0 || rule->dst_port != 0) {
        if ((packet->protocol != IPPROTO_TCP &&
             packet->protocol != IPPROTO_UDP) ||
            !packet->has_transport_header)
            return false;

        if (rule->src_port != 0 && rule->src_port != packet->src_port)
            return false;
        if (rule->dst_port != 0 && rule->dst_port != packet->dst_port)
            return false;
    }

    if (rule->icmp_type_enabled || rule->icmp_code_enabled) {
        if (packet->protocol != IPPROTO_ICMP ||
            !packet->has_transport_header)
            return false;

        if (rule->icmp_type_enabled &&
            rule->icmp_type != packet->icmp_type)
            return false;
        if (rule->icmp_code_enabled &&
            rule->icmp_code != packet->icmp_code)
            return false;
    }

    return true;
}

static const char *protocol_name(__u8 protocol)
{
    switch (protocol) {
    case IPPROTO_ICMP:
        return "ICMP";
    case IPPROTO_TCP:
        return "TCP";
    case IPPROTO_UDP:
        return "UDP";
    default:
        return "OTHER";
    }
}

static void log_packet(const char *action, const char *reason,
                       const struct packet_info *packet,
                       unsigned int minute)
{
    unsigned int src_port = 0;
    unsigned int dst_port = 0;
    int icmp_type = -1;
    int icmp_code = -1;

    if ((packet->protocol == IPPROTO_TCP ||
         packet->protocol == IPPROTO_UDP) &&
        packet->has_transport_header) {
        src_port = ntohs(packet->src_port);
        dst_port = ntohs(packet->dst_port);
    }

    if (packet->protocol == IPPROTO_ICMP &&
        packet->has_transport_header) {
        icmp_type = packet->icmp_type;
        icmp_code = packet->icmp_code;
    }

    pr_info_ratelimited(
        "FWLOG action=%s reason=%s proto=%s(%u) "
        "src=%pI4:%u dst=%pI4:%u out=%s local=%02u:%02u "
        "icmp_type=%d icmp_code=%d fragment_nonfirst=%u\n",
        action, reason, protocol_name(packet->protocol), packet->protocol,
        &packet->src_ip, src_port, &packet->dst_ip, dst_port,
        packet->out_iface[0] ? packet->out_iface : "-",
        minute / 60U, minute % 60U,
        icmp_type, icmp_code, packet->fragment_nonfirst ? 1U : 0U);
}

static unsigned int hook_func(void *priv, struct sk_buff *skb,
                              const struct nf_hook_state *state)
{
    struct packet_info packet;
    struct firewall_rule clock_rule = { 0 };
    unsigned int minute = 0;
    unsigned int i;
    unsigned int verdict;

    if (!parse_packet(skb, state, &packet)) {
        read_lock_bh(&rule_lock);
        verdict = default_action;
        read_unlock_bh(&rule_lock);
        pr_warn_ratelimited(
            "FWLOG event=packet_parse_failed action=%s\n",
            verdict == NF_DROP ? "DROP" : "ACCEPT");
        return verdict;
    }

    read_lock_bh(&rule_lock);

    for (i = 0; i < FIREWALL_MAX_RULES; i++) {
        if (!rule_table[i].enabled)
            continue;
        minute = local_minute(&rule_table[i]);   // 计算每条规则用自己的时区偏移
        if (rule_matches(&rule_table[i], &packet, minute)) {
            // First Hit：命中后立即执行该规则自己的动作。
            verdict = (rule_table[i].action == FW_ACTION_DROP) ? NF_DROP : NF_ACCEPT;
            log_packet(verdict == NF_DROP ? "DROP" : "ACCEPT",
                       "rule_hit", &packet, minute);
            read_unlock_bh(&rule_lock);
            return verdict;
        }
    }
    verdict = default_action;
    read_unlock_bh(&rule_lock);

    // 无匹配 → 执行默认策略
    if (verdict == NF_DROP || log_accept) {
        minute = local_minute(&clock_rule);
        log_packet(verdict == NF_DROP ? "DROP" : "ACCEPT",
                   "default_policy", &packet, minute);
    }
    return verdict;
}

static int validate_rule(const struct firewall_rule *rule)
{
    if (rule->abi_version != FIREWALL_RULE_ABI_VERSION)
        return -EPROTO;

    if (rule->enabled > 1 || rule->time_enabled > 1 ||
        rule->icmp_type_enabled > 1 || rule->icmp_code_enabled > 1)
        return -EINVAL;

    if (rule->protocol != 0 && rule->protocol != IPPROTO_ICMP &&
        rule->protocol != IPPROTO_TCP && rule->protocol != IPPROTO_UDP)
        return -EINVAL;

    if (rule->start_minute > 1439 || rule->end_minute > 1439)
        return -EINVAL;

    if (rule->tz_offset_minutes < -1440 ||
        rule->tz_offset_minutes > 1440)
        return -EINVAL;

    if ((rule->src_port != 0 || rule->dst_port != 0) &&
        rule->protocol != IPPROTO_TCP && rule->protocol != IPPROTO_UDP)
        return -EINVAL;

    if ((rule->icmp_type_enabled || rule->icmp_code_enabled) &&
        rule->protocol != IPPROTO_ICMP)
        return -EINVAL;

    if (rule->action != FW_ACTION_ACCEPT && rule->action != FW_ACTION_DROP)  // 增加了对 action 的验证
        return -EINVAL;

    if (rule->reserved[0] != 0 || rule->reserved[1] != 0)
        return -EINVAL;

    if (!memchr(rule->out_iface, '\0', FIREWALL_IFACE_LEN))
        return -EINVAL;

    return 0;
}

static bool same_match(const struct firewall_rule *left,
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

static bool same_rule(const struct firewall_rule *left,
                      const struct firewall_rule *right)
{
    return same_match(left, right) && left->action == right->action;
}

static int find_rule_locked(const struct firewall_rule *rule)
{
    unsigned int i;

    for (i = 0; i < FIREWALL_MAX_RULES; i++) {
        if (rule_table[i].enabled && same_rule(&rule_table[i], rule))
            return (int)i;
    }
    return -ENOENT;
}

static int check_conflict_locked(const struct firewall_rule *rule,
                                 int ignored_index)
{
    unsigned int i;

    for (i = 0; i < FIREWALL_MAX_RULES; i++) {
        if ((int)i == ignored_index || !rule_table[i].enabled)
            continue;
        if (!same_match(&rule_table[i], rule))
            continue;
        return rule_table[i].action == rule->action ? -EEXIST : -EADDRINUSE;
    }
    return 0;
}

static int add_rule(const struct firewall_rule *rule, int *changed_index)
{
    unsigned int i;
    int error;

    write_lock_bh(&rule_lock);
    error = check_conflict_locked(rule, -1);
    if (error)
        goto out;

    for (i = 0; i < FIREWALL_MAX_RULES; i++) {
        if (!rule_table[i].enabled) {
            rule_table[i] = *rule;
            *changed_index = (int)i;
            error = 0;
            goto out;
        }
    }
    error = -ENOSPC;

out:
    write_unlock_bh(&rule_lock);
    return error;
}

static int delete_rule(const struct firewall_rule *rule, int *changed_index)
{
    int index;

    write_lock_bh(&rule_lock);
    index = find_rule_locked(rule);
    if (index >= 0) {
        unsigned int i;

        for (i = (unsigned int)index; i + 1 < FIREWALL_MAX_RULES; i++)
            rule_table[i] = rule_table[i + 1];
        memset(&rule_table[FIREWALL_MAX_RULES - 1], 0,
               sizeof(rule_table[FIREWALL_MAX_RULES - 1]));
        *changed_index = index;
    }
    write_unlock_bh(&rule_lock);
    return index < 0 ? index : 0;
}

static int update_rule(const struct firewall_rule *old_rule,
                       const struct firewall_rule *new_rule,
                       int *changed_index)
{
    int index;
    int error;

    write_lock_bh(&rule_lock);
    index = find_rule_locked(old_rule);
    if (index < 0) {
        error = index;
        goto out;
    }

    error = check_conflict_locked(new_rule, index);
    if (error)
        goto out;

    rule_table[index] = *new_rule;
    *changed_index = index;
out:
    write_unlock_bh(&rule_lock);
    return error;
}

static void flush_rules(void)
{
    write_lock_bh(&rule_lock);
    memset(rule_table, 0, sizeof(rule_table));
    write_unlock_bh(&rule_lock);
}

static int sync_state(const struct firewall_sync_payload *state)
{
    unsigned int i;
    unsigned int j;

    if (state->default_action != FW_ACTION_ACCEPT &&
        state->default_action != FW_ACTION_DROP)
        return -EINVAL;
    if (state->rule_count > FIREWALL_MAX_RULES)
        return -E2BIG;

    for (i = 0; i < state->rule_count; i++) {
        int error = validate_rule(&state->rules[i]);

        if (error)
            return error;
        if (!state->rules[i].enabled)
            return -EINVAL;
        for (j = 0; j < i; j++) {
            if (!same_match(&state->rules[i], &state->rules[j]))
                continue;
            return state->rules[i].action == state->rules[j].action ?
                   -EEXIST : -EADDRINUSE;
        }
    }

    write_lock_bh(&rule_lock);
    memset(rule_table, 0, sizeof(rule_table));
    memcpy(rule_table, state->rules,
           state->rule_count * sizeof(rule_table[0]));
    default_action = state->default_action == FW_ACTION_DROP ?
                     NF_DROP : NF_ACCEPT;
    write_unlock_bh(&rule_lock);
    return 0;
}

static int expected_payload_length(fw_u32 command)
{
    switch (command) {
    case FIREWALL_CMD_ADD_RULE:
    case FIREWALL_CMD_DEL_RULE:
        return FIREWALL_RULE_WIRE_SIZE;
    case FIREWALL_CMD_UPDATE_RULE:
        return FIREWALL_UPDATE_PAYLOAD_SIZE;
    case FIREWALL_CMD_FLUSH_RULES:
    case FIREWALL_CMD_TOGGLE_MODE:
        return 0;
    case FIREWALL_CMD_SET_MODE:
        return sizeof(fw_u32);
    case FIREWALL_CMD_SYNC_STATE:
        return FIREWALL_SYNC_PAYLOAD_SIZE;
    default:
        return -EINVAL;
    }
}

static ssize_t write_controlinfo(struct file *file,
                                 const char __user *buffer,
                                 size_t length, loff_t *offset)
{
    struct firewall_cmd_header header;
    struct firewall_rule rules[2];
    fw_u32 requested_mode;
    unsigned char *payload = NULL;
    int expected;
    int changed_index = -1;
    int error = 0;

    (void)file;
    (void)offset;

    if (length < sizeof(header))
        return -EINVAL;
    if (copy_from_user(&header, buffer, sizeof(header)))
        return -EFAULT;

    if (header.abi_version != FIREWALL_CMD_ABI_VERSION ||
        header.reserved != 0)
        return -EPROTO;

    expected = expected_payload_length(header.command);
    if (expected < 0 || header.data_length != (fw_u32)expected ||
        length != sizeof(header) + header.data_length ||
        header.data_length > FIREWALL_SYNC_PAYLOAD_SIZE)
        return -EINVAL;

    if (header.data_length) {
        payload = memdup_user(buffer + sizeof(header), header.data_length);
        if (IS_ERR(payload))
            return PTR_ERR(payload);
    }

    switch (header.command) {
    case FIREWALL_CMD_ADD_RULE:
        memcpy(&rules[0], payload, sizeof(rules[0]));
        rules[0].enabled = 1;
        error = validate_rule(&rules[0]);
        if (!error)
            error = add_rule(&rules[0], &changed_index);
        break;
    case FIREWALL_CMD_DEL_RULE:
        memcpy(&rules[0], payload, sizeof(rules[0]));
        rules[0].enabled = 1;
        error = validate_rule(&rules[0]);
        if (!error)
            error = delete_rule(&rules[0], &changed_index);
        break;
    case FIREWALL_CMD_UPDATE_RULE:
        memcpy(rules, payload, sizeof(rules));
        rules[0].enabled = 1;
        rules[1].enabled = 1;
        error = validate_rule(&rules[0]);
        if (!error)
            error = validate_rule(&rules[1]);
        if (!error)
            error = update_rule(&rules[0], &rules[1], &changed_index);
        break;
    case FIREWALL_CMD_FLUSH_RULES:
        flush_rules();
        break;
    case FIREWALL_CMD_TOGGLE_MODE:
        write_lock_bh(&rule_lock);
        default_action = default_action == NF_ACCEPT ? NF_DROP : NF_ACCEPT;
        requested_mode = default_action == NF_DROP ?
                         FW_ACTION_DROP : FW_ACTION_ACCEPT;
        write_unlock_bh(&rule_lock);
        break;
    case FIREWALL_CMD_SET_MODE:
        memcpy(&requested_mode, payload, sizeof(requested_mode));
        if (requested_mode != FW_ACTION_ACCEPT &&
            requested_mode != FW_ACTION_DROP) {
            error = -EINVAL;
            break;
        }
        write_lock_bh(&rule_lock);
        default_action = requested_mode == FW_ACTION_DROP ?
                         NF_DROP : NF_ACCEPT;
        write_unlock_bh(&rule_lock);
        break;
    case FIREWALL_CMD_SYNC_STATE:
        error = sync_state((const struct firewall_sync_payload *)payload);
        break;
    default:
        error = -EINVAL;
        break;
    }

    if (error) {
        pr_warn("FWLOG event=command_rejected command=%u error=%d\n",
                header.command, error);
        kfree(payload);
        return error;
    }

    kfree(payload);
    switch (header.command) {
    case FIREWALL_CMD_ADD_RULE:
        pr_info("FWLOG event=rule_added index=%d\n", changed_index);
        break;
    case FIREWALL_CMD_DEL_RULE:
        pr_info("FWLOG event=rule_deleted index=%d\n", changed_index);
        break;
    case FIREWALL_CMD_UPDATE_RULE:
        pr_info("FWLOG event=rule_updated index=%d\n", changed_index);
        break;
    case FIREWALL_CMD_FLUSH_RULES:
        pr_info("FWLOG event=rules_flushed\n");
        break;
    case FIREWALL_CMD_TOGGLE_MODE:
    case FIREWALL_CMD_SET_MODE:
        pr_info("FWLOG event=mode_changed default_action=%s\n",
                requested_mode == FW_ACTION_DROP ? "DROP" : "ACCEPT");
        break;
    case FIREWALL_CMD_SYNC_STATE:
        pr_info("FWLOG event=state_synchronized\n");
        break;
    }

    return length;
}

static const struct file_operations firewall_fops = {
    .owner = THIS_MODULE,
    .write = write_controlinfo,
};

static int __init initmodule(void)
{
    int error;

    if (sizeof(struct firewall_rule) != FIREWALL_RULE_WIRE_SIZE ||
        sizeof(struct firewall_cmd_header) != FIREWALL_CMD_HEADER_WIRE_SIZE ||
        sizeof(struct firewall_sync_payload) != FIREWALL_SYNC_PAYLOAD_SIZE) {
        pr_err("FWLOG event=module_load_failed reason=abi_size actual=%zu expected=%u\n",
               sizeof(struct firewall_rule), FIREWALL_RULE_WIRE_SIZE);
        return -EINVAL;
    }

    rwlock_init(&rule_lock);  // 锁初始化
    memset(rule_table, 0, sizeof(rule_table));  // 多规则表初始化（全部置0）

    error = register_chrdev(FIREWALL_DEVICE_MAJOR, FIREWALL_DEVICE_NAME,
                            &firewall_fops);
    if (error < 0) {
        pr_err("FWLOG event=module_load_failed reason=register_chrdev error=%d\n",
               error);
        return error;
    }

    firewall_hook.hook = hook_func;
    firewall_hook.hooknum = NF_INET_POST_ROUTING;
    firewall_hook.pf = NFPROTO_IPV4;
    firewall_hook.priority = NF_IP_PRI_FIRST;

    error = nf_register_net_hook(&init_net, &firewall_hook);
    if (error != 0) {
        unregister_chrdev(FIREWALL_DEVICE_MAJOR, FIREWALL_DEVICE_NAME);
        pr_err("FWLOG event=module_load_failed reason=register_hook error=%d\n",
               error);
        return error;
    }

    pr_info("FWLOG event=module_loaded hook=POST_ROUTING major=%d abi=%u\n",
            FIREWALL_DEVICE_MAJOR, FIREWALL_RULE_ABI_VERSION);
    return 0;
}

static void __exit cleanupmodule(void)
{
    nf_unregister_net_hook(&init_net, &firewall_hook);
    unregister_chrdev(FIREWALL_DEVICE_MAJOR, FIREWALL_DEVICE_NAME);
    pr_info("FWLOG event=module_unloaded\n");
}

module_init(initmodule);
module_exit(cleanupmodule);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Firewall project team");
MODULE_DESCRIPTION("Step 2 multi-factor multi-rule Netfilter firewall");
MODULE_VERSION("2.0");
