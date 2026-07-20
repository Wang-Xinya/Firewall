#include <linux/errno.h>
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

#define MAX_RULES 64  // 多规则表最多容纳规则数
static struct firewall_rule rule_table[MAX_RULES];  // 多规则表 全局数组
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
    unsigned int minute;
    int i;
    unsigned int verdict = default_action;

    if (!parse_packet(skb, state, &packet))
        return NF_ACCEPT;

    read_lock_bh(&rule_lock);

    for (i = 0; i < MAX_RULES; i++) {
        if (!rule_table[i].enabled)
            continue;
        minute = local_minute(&rule_table[i]);   // 计算每条规则用自己的时区偏移
        if (rule_matches(&rule_table[i], &packet, minute)) {
            // 根据规则自带的 action 决定（目前全为 DROP）
            verdict = (rule_table[i].action == FW_ACTION_DROP) ? NF_DROP : NF_ACCEPT;
            log_packet(verdict == NF_DROP ? "DROP" : "ACCEPT",
                       "rule_hit", &packet, minute);
            read_unlock_bh(&rule_lock);
            return verdict;
        }
    }
    read_unlock_bh(&rule_lock);

    // 无匹配 → 执行默认策略
    if (log_accept)
        log_packet(default_action == NF_DROP ? "DROP" : "ACCEPT",
                   "default_policy", &packet, minute);
    return default_action;
}

static int validate_rule(struct firewall_rule *rule)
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

    if ((rule->src_port != 0 || rule->dst_port != 0) &&
        rule->protocol != IPPROTO_TCP && rule->protocol != IPPROTO_UDP)
        return -EINVAL;

    if ((rule->icmp_type_enabled || rule->icmp_code_enabled) &&
        rule->protocol != IPPROTO_ICMP)
        return -EINVAL;

    if (rule->action != FW_ACTION_ACCEPT && rule->action != FW_ACTION_DROP)  // 增加了对 action 的验证
        return -EINVAL;

    rule->out_iface[FIREWALL_IFACE_LEN - 1] = '\0';
    return 0;
}

static ssize_t write_controlinfo(struct file *file, const char __user *buffer,  // 暂且使用版
                                 size_t length, loff_t *offset)
{
    struct firewall_rule new_rule;
    int i, error;

    (void)file; (void)offset;

    // length == 0 表示无操作（先不实现清空）
    if (length == 0)
        return 0;

    if (length != sizeof(new_rule))
        return -EINVAL;

    if (copy_from_user(&new_rule, buffer, sizeof(new_rule)))
        return -EFAULT;

    // 为了测试，先强制设置 action = DROP，enabled = 1
    new_rule.action = FW_ACTION_DROP;
    new_rule.enabled = 1;

    error = validate_rule(&new_rule);
    if (error)
        return error;

    write_lock_bh(&rule_lock);
    for (i = 0; i < MAX_RULES; i++) {
        if (rule_table[i].enabled == 0) {   // 找到空槽
            rule_table[i] = new_rule;
            write_unlock_bh(&rule_lock);
            pr_info("FWLOG event=rule_added index=%d\n", i);
            return sizeof(new_rule);
        }
    }
    write_unlock_bh(&rule_lock);

    pr_warn("FWLOG event=rule_rejected reason=table_full\n");
    return -ENOSPC;
}

static const struct file_operations firewall_fops = {
    .owner = THIS_MODULE,
    .write = write_controlinfo,
};

static int __init initmodule(void)
{
    int error;

    if (sizeof(struct firewall_rule) != FIREWALL_RULE_WIRE_SIZE) {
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
