# 支持多要素与多规则的包过滤防火墙

基于 Linux 内核模块与 Netfilter 的包过滤防火墙原型系统。本仓库在课程 Demo 的基础上分阶段扩展，当前已完成 **任务2：内核程序中多规则包过滤逻辑实现**。

> 当前版本能够支持多规则 + 切换黑/白名单（详见后续 **9.多规则+黑白名单运行与测试**部分）；用户与内核通信、持久化和图形化管理界面将在后续步骤中完成。

## 1. 当前功能

### 1.1 1.0 版本原有功能

- 将原先散落的单条规则全局变量封装为统一规则结构体：支持 IPv4 报文过滤；支持 ICMP、TCP、UDP 协议；支持源/目的 IPv4 地址匹配；支持 TCP/UDP 源端口和目的端口匹配；省略的匹配字段表示“任意值”；增加时间段匹配，支持普通时间区间和跨午夜时间区间；增加输出网络接口匹配，例如 `ens33`；增加 ICMP `type` 与 `code` 匹配；
- 通过 `/dev/controlinfo` 字符设备将用户态规则传入内核；
- 在 `NF_INET_POST_ROUTING` 挂载 Netfilter hook，对即将从本机发出的报文进行检查。
- 用户态与内核态共享规则定义及 ABI 版本；
- 增加命令行参数合法性检查；
- 使用读写锁保护规则更新与报文匹配；
- 使用更安全的 `skb_header_pointer()` 解析报文头；
- 将过滤日志统一为结构化 `FWLOG` 格式；
- 日志记录协议、地址、端口、接口、本地时间和 ICMP 子类型等信息；
- 使用限速日志，避免高流量场景刷屏；
- 可通过模块参数选择是否记录放行报文；
- 提供用户态日志收集脚本，将内核日志保存到 `/var/log/firewall.log`。

### 1.2 2.0 版本新增功能

- 扩展了规则结构体：在 struct firewall_rule 中加入了规则动作 action
- 把单条规则全局变量改成了多规则表全局数组 rule_table：static struct firewall_rule rule_table[MAX_RULES];
- 改写了 hook_func，实现了 First Hit 策略下的包过滤：规则自带的动作（action）+ 默认策略（default_action）
- 修改了write_controlinfo函数，作为为了任务2测试暂且使用的版本，将在任务3中进行修改

## 2. 运行环境

本项目已在以下环境中完成编译和运行测试：

| 项目 | 环境 |
|---|---|
| 虚拟化平台 | VMware Workstation |
| 操作系统 | Ubuntu 22.04.1 LTS x86_64 |
| Linux 内核 | 6.8.0-134-generic |
| 内核编译器 | GCC 12.3.0 |
| 构建工具 | GNU Make 4.3 |
| Netfilter 挂载点 | `NF_INET_POST_ROUTING` |
| 字符设备 | `/dev/controlinfo`，主设备号 124，次设备号 0 |

其他 Ubuntu 22.04 内核版本通常也可运行，但必须安装与 `uname -r` 完全对应的内核头文件，并尽量使用与该内核一致的 GCC 主版本。

## 3. 代码结构

```text
Firewall/
├── Makefile                  # 编译内核模块与用户态配置程序
├── mod_firewall.c           # Netfilter 内核模块、规则匹配与日志输出
├── configure.c              # 用户态命令行配置程序
├── firewall_rule.h          # 用户态/内核态共享的规则结构和常量
├── collect_firewall_log.sh  # 将 FWLOG 持久化到 /var/log/firewall.log
├── README.md                # 项目说明、编译、运行与测试方法
└── docs/
    └── STEP1_DESIGN.md      # Step 1 总体设计说明（可选）
```

编译后会产生 `configure`、`mod_firewall.ko`、`*.o`、`*.mod*` 等文件。这些均为本机构建产物，不应提交到 GitHub。

## 4. 环境准备

内核模块开发可能导致系统异常，建议先创建虚拟机快照。

```bash
sudo apt update
sudo apt install -y \
  build-essential \
  make \
  binutils \
  libelf-dev \
  linux-headers-$(uname -r) \
  kmod \
  curl \
  iputils-ping
```

检查内核头文件：

```bash
uname -r
readlink -f /lib/modules/$(uname -r)/build
```

如果编译输出提示内核由 `gcc-12` 编译，但系统找不到该命令：

```bash
sudo apt install -y gcc-12
```

无需全局替换系统默认 GCC；内核构建系统会调用匹配的编译器。

## 5. 编译

在项目根目录执行：

```bash
make clean
make
```

成功后应生成：

```text
configure
mod_firewall.ko
```

检查模块与当前内核是否匹配：

```bash
modinfo ./mod_firewall.ko | grep -E 'filename|license|version|description|vermagic'
```

`vermagic` 中的内核版本应与 `uname -r` 一致。

## 6. 加载与卸载

### 6.1 加载模块

加载前确认主设备号 124 未被占用：

```bash
awk '$1 == 124 {print}' /proc/devices
```

无输出时加载模块：

```bash
sudo rm -f /dev/controlinfo
sudo insmod ./mod_firewall.ko log_accept=0
```

检查：

```bash
lsmod | grep '^mod_firewall'
sudo dmesg | grep FWLOG | tail -n 20
awk '$1 == 124 {print}' /proc/devices
```

如果设备文件尚未建立：

```bash
sudo mknod /dev/controlinfo c 124 0
sudo chmod 600 /dev/controlinfo
```

### 6.2 卸载模块

卸载：

```bash
sudo rmmod mod_firewall
sudo rm -f /dev/controlinfo
```

## 7. 配置命令

查看完整帮助：

```bash
./configure -h
```

基本格式：

```text
sudo ./configure                 # 关闭过滤（当前 2.0 版本暂时没有这个功能！）
sudo ./configure [options]       # 配置一条规则
```

参数说明：

| 参数 | 含义 |
|---|---|
| `-p any\|ping\|icmp\|tcp\|udp` | 协议；省略表示任意协议 |
| `-x IPv4` | 源 IPv4 地址 |
| `-y IPv4` | 目的 IPv4 地址 |
| `-m PORT` | TCP/UDP 源端口 |
| `-n PORT` | TCP/UDP 目的端口 |
| `-s HH:MM` | 本地时间段起点 |
| `-e HH:MM` | 本地时间段终点 |
| `-z MINUTES` | 相对 UTC 的分钟偏移；默认读取当前本地偏移 |
| `-i IFACE` | 输出接口，例如 `ens33` |
| `-T TYPE` | ICMP type，范围 0～255 |
| `-C CODE` | ICMP code，范围 0～255 |
| `-h` | 显示帮助 |

注意：

- `-s` 与 `-e` 必须同时出现；
- 时间段允许跨午夜，例如 `23:00-07:00`；
- TCP/UDP 端口必须与 TCP/UDP 规则配合；
- ICMP type/code 必须与 ICMP 规则配合；
- 所有被省略的匹配字段均视为通配字段。

## 8. 使用示例

### 8.1 按 ICMP 子类型过滤 ping 请求

普通 IPv4 Echo Request 通常为 `type=8, code=0`：

```bash
sudo ./configure -p icmp -T 8 -C 0
ping -c 3 8.8.8.8
```

测试完成后关闭过滤：

```bash
sudo ./configure
```

### 8.2 按输出接口过滤

查看默认输出接口：

```bash
ip route | awk '/default/ {print $5; exit}'
```

假设输出为 `ens33`：

```bash
sudo ./configure -p icmp -T 8 -C 0 -i ens33
ping -c 3 8.8.8.8
sudo ./configure
```

### 8.3 按时间段过滤

在每天 23:00 到次日 07:00 过滤指定目的地址的 ICMP 请求：

```bash
sudo ./configure \
  -p icmp \
  -y 8.8.8.8 \
  -T 8 \
  -C 0 \
  -s 23:00 \
  -e 07:00
```

### 8.4 组合多种匹配要素

仅在 `ens33` 上、每天 08:00～12:00，阻止发往 `8.8.8.8` 的 ICMP Echo Request：

```bash
sudo ./configure \
  -p icmp \
  -y 8.8.8.8 \
  -i ens33 \
  -T 8 \
  -C 0 \
  -s 08:00 \
  -e 12:00
```

### 8.5 TCP 端口过滤

阻止通过 `ens33` 发往 TCP 443 端口的流量：

```bash
sudo ./configure -p tcp -n 443 -i ens33
curl -I --max-time 5 https://www.baidu.com
sudo ./configure
```

## 9. 多规则+黑白名单 运行与测试

### 9.1 黑名单测试

当前代码是黑名单版本
make 后在另一个终端开启：sudo dmesg -w | grep FWLOG 方便随时看日志

```bash
sudo insmod ./mod_firewall.ko log_accept=0
```
注：log_accept=0/1 决定日志中是否记录默认动作（1 代表默认动作也记录）

先设置 3 条规则：
```bash
# 规则1（存入 index=0）：丢弃所有发往 8.8.8.8 的 ICMP 包
sudo ./configure -p ping -y 8.8.8.8

# 规则2（存入 index=1）：丢弃所有发往 8.8.8.8 的 TCP 80 端口包
sudo ./configure -p tcp -y 8.8.8.8 -n 80

# 规则3（存入 index=2）：丢弃所有发往 8.8.8.8 的 UDP 53 端口包
sudo ./configure -p udp -y 8.8.8.8 -n 53
```
在日志中可以看到类似于以下的预期输出：
```bash
# 预期输出：
# FWLOG event=rule_added index=0
# FWLOG event=rule_added index=1
# FWLOG event=rule_added index=2
```

然后开始测试：
```bash
# 测试1：Ping 8.8.8.8 → 应该匹配规则1（index=0），DROP
ping -c 1 8.8.8.8

# 测试2：curl 访问 8.8.8.8 的 80 端口 → 匹配规则2（index=1），DROP
curl -m 1 8.8.8.8

# 测试3：用 nslookup 发 DNS 查询（UDP 53）→ 匹配规则3（index=2），DROP
nslookup google.com 8.8.8.8
```

预期日志输出（在 dmesg 中）形如：
```text
FWLOG action=DROP reason=rule_hit proto=ICMP(1) src=... dst=8.8.8.8 ...
FWLOG action=DROP reason=rule_hit proto=TCP(6) src=... dst=8.8.8.8 ...
FWLOG action=DROP reason=rule_hit proto=UDP(17) src=... dst=8.8.8.8 ...
```

测试结束后卸载模块：
```bash
sudo rmmod mod_firewall
```

### 9.2 白名单测试

首先把代码手动改成白名单版本：（很抱歉目前只能用这种手动的方法进行修改哈哈）
mod_firewall.c中：
static unsigned int default_action = NF_ACCEPT; 改为 NF_DROP （默认DROP）
write_controlinfo 函数中 new_rule.action = FW_ACTION_DROP; 改为 FW_ACTION_ACCEPT （添加的规则是ACCEPT）

开始测试：（操作与黑名单基本相同）
```bash
make clean
make
sudo insmod ./mod_firewall.ko log_accept=0
```
另一个终端开启：sudo dmesg -w | grep FWLOG 看日志

此时应该什么都无法访问（全部被 DROP 了）
设置和9.1中一样的 3 条规则：
```bash
# 规则1（存入 index=0）：放行所有发往 8.8.8.8 的 ICMP 包
sudo ./configure -p ping -y 8.8.8.8

# 规则2（存入 index=1）：放行所有发往 8.8.8.8 的 TCP 80 端口包
sudo ./configure -p tcp -y 8.8.8.8 -n 80

# 规则3（存入 index=2）：放行所有发往 8.8.8.8 的 UDP 53 端口包
sudo ./configure -p udp -y 8.8.8.8 -n 53
```

开始测试：
```bash
# 测试1：Ping 8.8.8.8 → 应该匹配规则1（index=0），ACCEPT
ping -c 1 8.8.8.8

# 测试2：curl 访问 8.8.8.8 的 80 端口 → 匹配规则2（index=1），ACCEPT
curl -m 1 8.8.8.8

# 测试3：用 nslookup 发 DNS 查询（UDP 53）→ 匹配规则3（index=2），ACCEPT
nslookup google.com 8.8.8.8
```

预期日志输出也都会是 ACCEPT

测试结束后卸载模块：
```bash
sudo rmmod mod_firewall
```

注：实际上能够支持多规则表中同时存在动作为 ACCEPT 的规则和动作为 DROP的规则，但是由于当前还没有完整的多规则表修改逻辑，只能简单地给规则全都设定为 ACCEPT 和 DROP。在任务3中，传入的规则可以自选 ACCEPT/DROP 动作

## 10. 日志查看与保存

### 10.1 实时查看内核日志

```bash
sudo dmesg -w | grep --line-buffered FWLOG
```

典型日志包含：

```text
FWLOG action=DROP reason=single_rule_match proto=ICMP(1) \
src=192.168.1.10:0 dst=8.8.8.8:0 out=ens33 \
local=22:15 icmp_type=8 icmp_code=0 fragment_nonfirst=0
```

### 10.2 开启 ACCEPT 日志

默认只记录命中的规则的动作，避免正常流量刷屏。调试时要是想记录所有的（包括默认动作），可在加载模块时开启：

```bash
sudo insmod ./mod_firewall.ko log_accept=1
```

模块已加载时也可以修改：

```bash
echo 1 | sudo tee /sys/module/mod_firewall/parameters/log_accept
```

### 10.3 保存日志到文件

```bash
sudo chmod +x ./collect_firewall_log.sh
sudo ./collect_firewall_log.sh
```

日志保存位置：

```text
/var/log/firewall.log
```

按 `Ctrl+C` 停止收集。

## 11. 建议测试流程

1. 创建虚拟机快照；
2. `make clean && make`；
3. `sudo insmod ./mod_firewall.ko log_accept=0`；
4. 验证 `lsmod`、`dmesg` 和 `/proc/devices`；
5. 开启一个终端实时观察 `FWLOG`；
6. 测试多要素+多规则+黑白名单；
7. 最后卸载模块并删除设备文件。

建议至少覆盖以下用例：（以黑名单为例）

| 编号 | 测试内容 | 预期结果 |
|---|---|---|
| T1 | 规则未启用 | 报文正常放行 |
| T2 | 协议不匹配 | 放行 |
| T3 | IP/端口完全匹配 | 丢弃并输出 FWLOG |
| T4 | 时间段内 | 继续检查其他字段，全部匹配后丢弃 |
| T5 | 时间段外 | 放行 |
| T6 | 跨午夜时间段 | 两侧时间均能正确匹配 |
| T7 | 输出接口匹配/不匹配 | 分别丢弃/放行 |
| T8 | ICMP type/code 匹配/不匹配 | 分别丢弃/放行 |
| T9 | 非法命令行参数 | 用户态程序拒绝并提示错误 |
| T10 | 关闭过滤（2.0暂无此功能） | 网络立即恢复 |

## 12. 常见问题

### 12.1 `gcc-12: not found`

```bash
sudo apt install -y gcc-12
make clean
make
```

### 12.2 `/lib/modules/.../build: No such file or directory`

```bash
sudo apt install -y linux-headers-$(uname -r)
```

### 12.3 `insmod: ERROR: could not insert module ...`

检查：

```bash
modinfo ./mod_firewall.ko | grep vermagic
uname -r
sudo dmesg | tail -n 30
```

`vermagic` 必须与当前内核匹配。若 Secure Boot 开启，未签名模块也可能被拒绝。

### 12.4 主设备号 124 已占用

```bash
awk '$1 == 124 {print}' /proc/devices
```

如果加载模块之前已有输出，需要修改用户态和内核态共用的设备号，并保持两端一致。

### 12.5 配置后网络无法访问

先关闭过滤：（2.0暂时无此功能，请直接卸载模块）

```bash
sudo ./configure
```

仍未恢复时卸载模块：

```bash
sudo rmmod mod_firewall
```
