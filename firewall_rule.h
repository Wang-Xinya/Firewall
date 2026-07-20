#ifndef FIREWALL_RULE_H
#define FIREWALL_RULE_H

#define FIREWALL_RULE_ABI_VERSION 1U
#define FIREWALL_DEVICE_NAME "controlinfo"
#define FIREWALL_DEVICE_PATH "/dev/controlinfo"
#define FIREWALL_DEVICE_MAJOR 124
#define FIREWALL_DEVICE_MINOR 0
#define FIREWALL_IFACE_LEN 16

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

#endif
