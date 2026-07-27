# 支持多要素与多规则的包过滤防火墙

基于 Linux 内核模块与 Netfilter 的包过滤防火墙原型系统。本仓库在课程 Demo 的基础上分阶段扩展，当前已完成 **任务3：多规则下的内核—用户通信、用户态规则副本、冲突检查和持久化**。

> 当前版本已支持多规则、黑/白名单切换、命令式规则管理与持久化恢复（详见后续 **7. 配置命令**、**9. 多规则+黑白名单运行与测试**部分）；图形化管理界面将在后续步骤中完成，可直接调用 `firewall_manager.h` 提供的接口。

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

### 1.3 3.0 版本新增功能

- 定义用户态/内核态共用的命令头 `firewall_cmd_header` 与命令码，重写 `write_controlinfo`，支持规则添加、删除、修改、清空、模式设置及全表原子同步
- 新增用户态规则管理模块 `firewall_manager`：维护本地规则表副本，对增/改请求执行容量检查、重复检查和 ACCEPT/DROP 动作冲突检查
- 每条规则可通过 `-a accept|drop` 显式指定动作；黑/白名单通过 `mode blacklist|whitelist` 切换默认策略，无需再改内核源码重编译
- 规则与默认模式持久化到 `/etc/firewall/rules.conf`（版本化二进制 + 完整性校验）；模块重载后可用 `restore` 原子恢复
- `configure` 升级为命令式管理程序：`add` / `update` / `delete` / `flush` / `list` / `mode` / `restore`
- 为后续图形化界面预留稳定调用接口（`firewall_manager.h`）

## 2. 运行环境

本项目已在以下环境中完成编译和运行测试：

| 项目 | 环境 |
|---|---|
| 虚拟化平台 | VMware Workstation |
| 操作系统 | Ubuntu 22.04.5 LTS x86_64 |
| Linux 内核 | 6.8.0-124-generic |
| 内核编译器 | GCC 12.3.0 |
| 构建工具 | GNU Make 4.3 |
| Netfilter 挂载点 | `NF_INET_POST_ROUTING` |
| 字符设备 | `/dev/controlinfo`，主设备号 124，次设备号 0 |
| 持久化文件 | `/etc/firewall/rules.conf` |

其他 Ubuntu 22.04 内核版本通常也可运行，但必须安装与 `uname -r` 完全对应的内核头文件，并尽量使用与该内核一致的 GCC 主版本。

## 3. 代码结构

```text
Firewall/
├── Makefile                  # 编译内核模块与用户态配置程序
├── mod_firewall.c            # Netfilter 内核模块、规则匹配、命令处理与日志输出
├── configure.c               # 用户态命令行配置/管理程序
├── firewall_rule.h           # 用户态/内核态共享的规则结构、命令协议和常量
├── firewall_manager.h        # 规则管理接口（可供 CLI / 后续 GUI 调用）
├── firewall_manager.c        # 本地副本、冲突检查、持久化与内核通信
├── collect_firewall_log.sh   # 将 FWLOG 持久化到 /var/log/firewall.log
├── tests/
│   └── test_firewall_manager.c  # 用户态校验与持久化单元测试
├── README.md                 # 项目说明、编译、运行与测试方法
└── docs/
    └── STEP1_DESIGN.md       # Step 1 总体设计说明（可选）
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

可选：运行不依赖内核模块的用户态单元测试：

```bash
make test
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
./configure help
```

基本格式：

```text
sudo ./configure add [options]              # 添加一条规则
sudo ./configure update INDEX [options]     # 修改指定编号规则
sudo ./configure delete INDEX               # 删除指定编号规则
sudo ./configure flush                      # 清空全部规则
sudo ./configure mode blacklist|whitelist   # 切换黑/白名单
sudo ./configure restore                    # 从持久化文件恢复到内核
sudo ./configure list                       # 查看本地规则副本与模式
```

为兼容前一阶段写法，省略 `add` 时也按添加处理：

```bash
sudo ./configure -p tcp -n 443 -a drop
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
| `-a accept\|drop` | 规则动作；默认 `drop` |
| `-h` | 显示帮助 |

注意：

- `-s` 与 `-e` 必须同时出现；
- 时间段允许跨午夜，例如 `23:00-07:00`；
- TCP/UDP 端口必须与 TCP/UDP 规则配合；
- ICMP type/code 必须与 ICMP 规则配合；
- 所有被省略的匹配字段均视为通配字段；
- 持久化文件位于 `/etc/firewall/rules.conf`，管理命令通常需要 `sudo`；
- `list` 读取本地副本；查看系统态文件时请使用 `sudo ./configure list`。

## 8. 使用示例

### 8.1 按 ICMP 子类型过滤 ping 请求

普通 IPv4 Echo Request 通常为 `type=8, code=0`：

```bash
sudo ./configure add -p icmp -T 8 -C 0 -a drop
ping -c 3 8.8.8.8
```

### 8.2 按输出接口过滤

查看默认输出接口：

```bash
ip route | awk '/default/ {print $5; exit}'
```

假设输出为 `ens33`：

```bash
sudo ./configure add -p icmp -T 8 -C 0 -i ens33 -a drop
ping -c 3 8.8.8.8
```

### 8.3 按时间段过滤

在每天 23:00 到次日 07:00 过滤指定目的地址的 ICMP 请求：

```bash
sudo ./configure add \
  -p icmp \
  -y 8.8.8.8 \
  -T 8 \
  -C 0 \
  -s 23:00 \
  -e 07:00 \
  -a drop
```

### 8.4 组合多种匹配要素

仅在 `ens33` 上、每天 08:00～12:00，阻止发往 `8.8.8.8` 的 ICMP Echo Request：

```bash
sudo ./configure add \
  -p icmp \
  -y 8.8.8.8 \
  -i ens33 \
  -T 8 \
  -C 0 \
  -s 08:00 \
  -e 12:00 \
  -a drop
```

### 8.5 TCP 端口过滤

阻止通过 `ens33` 发往 TCP 443 端口的流量：

```bash
sudo ./configure add -p tcp -n 443 -i ens33 -a drop
curl -I --max-time 5 https://www.baidu.com
```

### 8.6 修改、删除与模式切换

```bash
sudo ./configure list
sudo ./configure update 0 -p tcp -n 443 -a accept
sudo ./configure delete 0
sudo ./configure mode whitelist
sudo ./configure restore
```

## 9. 多规则+黑白名单 运行与测试

建议开两个终端：终端 A 看日志，终端 B 执行配置与业务命令。

终端 A：

```bash
sudo dmesg -w | grep --line-buffered FWLOG
```

### 9.1 黑名单测试

黑名单含义：未命中规则时默认 `ACCEPT`；命中规则时执行规则自身动作。

```bash
sudo insmod ./mod_firewall.ko log_accept=0
sudo ./configure mode blacklist
```

注：`log_accept=0/1` 决定日志中是否记录默认 ACCEPT 动作（1 代表默认动作也记录）。

先设置 3 条规则：

```bash
# 规则1（存入 index=0）：丢弃所有发往 8.8.8.8 的 ICMP 包
sudo ./configure add -p ping -y 8.8.8.8 -a drop

# 规则2（存入 index=1）：丢弃所有发往 8.8.8.8 的 TCP 80 端口包
sudo ./configure add -p tcp -y 8.8.8.8 -n 80 -a drop

# 规则3（存入 index=2）：丢弃所有发往 8.8.8.8 的 UDP 53 端口包
sudo ./configure add -p udp -y 8.8.8.8 -n 53 -a drop
```

在日志中可以看到类似于以下的预期输出：

```text
FWLOG event=rule_added index=0
FWLOG event=rule_added index=1
FWLOG event=rule_added index=2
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

测试结束后可清空或卸载：

```bash
sudo ./configure flush
sudo rmmod mod_firewall
```

### 9.2 白名单测试

3.0 起无需再改源码重编译，直接切换模式即可。

```bash
sudo insmod ./mod_firewall.ko log_accept=0
sudo ./configure flush
sudo ./configure mode whitelist
```

此时未命中规则的流量默认 DROP。设置 3 条放行规则：

```bash
sudo ./configure add -p ping -y 8.8.8.8 -a accept
sudo ./configure add -p tcp -y 8.8.8.8 -n 80 -a accept
sudo ./configure add -p udp -y 8.8.8.8 -n 53 -a accept
```

开始测试：

```bash
ping -c 1 8.8.8.8
curl -m 1 8.8.8.8
nslookup google.com 8.8.8.8
```

预期命中规则的日志为 ACCEPT；未配置放行的其他流量应被默认策略 DROP。

测试结束后：

```bash
sudo ./configure flush
sudo ./configure mode blacklist
sudo rmmod mod_firewall
```

## 10. 日志查看与保存

### 10.1 实时查看内核日志

```bash
sudo dmesg -w | grep --line-buffered FWLOG
```

典型过滤日志包含：

```text
FWLOG action=DROP reason=rule_hit proto=TCP(6) \
src=192.168.159.128:44776 dst=185.125.188.60:443 out=ens33 \
local=08:10 icmp_type=-1 icmp_code=-1 fragment_nonfirst=0
```

典型管理事件：

```text
FWLOG event=rule_added index=0
FWLOG event=rule_updated index=0
FWLOG event=rule_deleted index=0
FWLOG event=rules_flushed
FWLOG event=mode_changed default_action=DROP
FWLOG event=state_synchronized
```

### 10.2 开启 ACCEPT 日志

默认只记录命中的规则动作，以及默认 DROP；调试时若要记录默认 ACCEPT，可在加载模块时开启：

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
2. `make clean && make`（可选再跑 `make test`）；
3. `sudo insmod ./mod_firewall.ko log_accept=0`；
4. 验证 `lsmod`、`dmesg` 和 `/proc/devices`；
5. 开启一个终端实时观察 `FWLOG`；
6. 测试多要素 + 多规则 + 黑白名单；
7. 按第 12 节测试冲突检查、容量上限、持久化恢复；
8. 最后卸载模块并删除设备文件。

建议至少覆盖以下用例：

| 编号 | 测试内容 | 预期结果 |
|---|---|---|
| T1 | 规则未启用 / 表为空且黑名单 | 报文正常放行 |
| T2 | 协议不匹配 | 走默认策略 |
| T3 | IP/端口完全匹配 | 执行规则动作并输出 FWLOG |
| T4 | 时间段内 | 继续检查其他字段，全部匹配后命中 |
| T5 | 时间段外 | 不命中该规则 |
| T6 | 跨午夜时间段 | 两侧时间均能正确匹配 |
| T7 | 输出接口匹配/不匹配 | 分别命中/不命中 |
| T8 | ICMP type/code 匹配/不匹配 | 分别命中/不命中 |
| T9 | 非法命令行参数 | 用户态程序拒绝并提示错误 |
| T10 | 删除规则 / flush | 对应流量恢复，或表被清空 |
| T11 | 重复规则 / 相反动作 | 用户态拒绝，规则表不变 |
| T12 | 第 65 条规则 | 提示 rule table is full |
| T13 | rmmod 后 restore | 规则与模式从文件恢复 |

## 12. 冲突检查、容量与持久化测试

均在管理终端执行；日志终端可对照观察 `FWLOG`。

### 12.1 冲突检查

```bash
sudo ./configure flush
sudo ./configure add -p tcp -n 80 -a drop
sudo ./configure add -p tcp -n 80 -a drop
# 预期：add failed: rule duplicates existing rule at index 0

sudo ./configure add -p tcp -n 80 -a accept
# 预期：add failed: rule conflicts with opposite action at index 0
```

### 12.2 容量检查

```bash
sudo ./configure flush
for i in $(seq 1 64); do
  sudo ./configure add -p tcp -n $i -a drop || echo "failed at $i"
done
sudo ./configure list
# 预期：Rules: 64/64

sudo ./configure add -p tcp -n 65 -a drop
# 预期：add failed: rule table is full (maximum 64)
```

### 12.3 持久化恢复

```bash
sudo ./configure flush
sudo ./configure add -p udp -n 53 -a drop
sudo ./configure mode whitelist
sudo ./configure list

sudo rmmod mod_firewall
sudo insmod ./mod_firewall.ko log_accept=0
sudo ./configure restore
sudo ./configure list
# 预期：模式仍为 whitelist，UDP/53 DROP 规则仍在
```

## 13. 常见问题

### 13.1 `gcc-12: not found`

```bash
sudo apt install -y gcc-12
make clean
make
```

### 13.2 `/lib/modules/.../build: No such file or directory`

```bash
sudo apt install -y linux-headers-$(uname -r)
```

### 13.3 `insmod: ERROR: could not insert module ...`

检查：

```bash
modinfo ./mod_firewall.ko | grep vermagic
uname -r
sudo dmesg | tail -n 30
```

`vermagic` 必须与当前内核匹配。若 Secure Boot 开启，未签名模块也可能被拒绝。

### 13.4 主设备号 124 已占用

```bash
awk '$1 == 124 {print}' /proc/devices
```

如果加载模块之前已有输出，需要修改用户态和内核态共用的设备号，并保持两端一致。

### 13.5 配置后网络无法访问

先查看并清理规则：

```bash
sudo ./configure list
sudo ./configure flush
sudo ./configure mode blacklist
```

仍未恢复时卸载模块：

```bash
sudo rmmod mod_firewall
sudo rm -f /dev/controlinfo
```

### 13.6 `./configure list` 提示 Permission denied

持久化文件由 root 创建（`/etc/firewall/rules.conf`，权限 `0600`）。请使用：

```bash
sudo ./configure list
```
