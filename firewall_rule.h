#ifndef FIREWALL_RULE_H
#define FIREWALL_RULE_H

#define FIREWALL_RULE_ABI_VERSION 1U
#define FIREWALL_DEVICE_NAME "controlinfo"
#define FIREWALL_DEVICE_PATH "/dev/controlinfo"
#define FIREWALL_DEVICE_MAJOR 124
#define FIREWALL_DEVICE_MINOR 0
#define FIREWALL_IFACE_LEN 16
#define FIREWALL_MAX_RULES 64U

#define FIREWALL_CMD_ABI_VERSION 1U
#define FIREWALL_CMD_ADD_RULE    0x01U
#define FIREWALL_CMD_DEL_RULE    0x02U
#define FIREWALL_CMD_UPDATE_RULE 0x03U
#define FIREWALL_CMD_FLUSH_RULES 0x04U
#define FIREWALL_CMD_TOGGLE_MODE 0x05U
#define FIREWALL_CMD_SET_MODE    0x06U
#define FIREWALL_CMD_SYNC_STATE  0x07U

// 规则动作
#define FW_ACTION_ACCEPT  0
#define FW_ACTION_DROP    1

#ifdef __KERNEL__
#include <linux/types.h>
typedef __u8  fw_u8;
typedef __u16 fw_u16;
typedef __s16 fw_s16;
typedef __u32 fw_u32;
#else
#include <stdint.h>
typedef uint8_t  fw_u8;
typedef uint16_t fw_u16;
typedef int16_t  fw_s16;
typedef uint32_t fw_u32;
#endif

/*
 * User space and kernel space share this exact 48-byte ABI.
 * IPv4 addresses and TCP/UDP ports are stored in network byte order.
 * A zero-valued match field means "any" unless a separate enabled flag exists.
 */
struct firewall_rule {
    fw_u32 abi_version;

    fw_u8 enabled;
    fw_u8 protocol;              /* 0:any, 1:ICMP, 6:TCP, 17:UDP */
    fw_u8 time_enabled;
    fw_u8 icmp_type_enabled;

    fw_u32 src_ip;
    fw_u32 dst_ip;

    fw_u16 src_port;
    fw_u16 dst_port;

    fw_u16 start_minute;         /* 0..1439 */
    fw_u16 end_minute;           /* 0..1439 */
    fw_s16 tz_offset_minutes;    /* local time = UTC + offset */

    fw_u8 icmp_code_enabled;
    fw_u8 icmp_type;
    fw_u8 icmp_code;
    fw_u8 action;                  // 新增：0=ACCEPT, 1=DROP
    fw_u8 reserved[2];             // 保持总大小 48 字节

    char out_iface[FIREWALL_IFACE_LEN];
};

#define FIREWALL_RULE_WIRE_SIZE 48U

/*
 * Every write to /dev/controlinfo contains one header followed immediately by
 * command-specific payload:
 *   ADD/DEL:    one firewall_rule
 *   UPDATE:     old firewall_rule, then new firewall_rule
 *   FLUSH:      no payload
 *   TOGGLE:     no payload (kept for the report's original protocol)
 *   SET_MODE:   one fw_u32 containing FW_ACTION_ACCEPT or FW_ACTION_DROP
 *   SYNC_STATE: one firewall_sync_payload for atomic full-table recovery
 */
struct firewall_cmd_header {
    fw_u32 abi_version;
    fw_u32 command;
    fw_u32 data_length;
    fw_u32 reserved;
};

struct firewall_sync_payload {
    fw_u32 default_action;
    fw_u32 rule_count;
    struct firewall_rule rules[FIREWALL_MAX_RULES];
};

#define FIREWALL_CMD_HEADER_WIRE_SIZE 16U
#define FIREWALL_UPDATE_PAYLOAD_SIZE (2U * FIREWALL_RULE_WIRE_SIZE)
#define FIREWALL_SYNC_PAYLOAD_SIZE \
    (8U + FIREWALL_MAX_RULES * FIREWALL_RULE_WIRE_SIZE)

#endif
