# 支持多要素与多规则的包过滤防火墙设计与实现

基于 Linux Netfilter 的 IPv4 包过滤防火墙原型。项目从课程 Demo 出发，经过四个可回溯阶段，完成多要素匹配、多规则 First-Hit 判决、用户态—内核态可靠通信、事务式规则持久化、结构化日志以及 Tkinter 图形化管理

系统结构概览：

<img src="./image/overview.png" alt="overview.png" title="overview.png" width="800">

## 导航

- [功能概览](#功能概览)
- [四阶段实现](#四阶段实现)
- [系统架构](#系统架构)
- [核心判决逻辑](#核心判决逻辑)
- [快速开始](#快速开始)
- [命令行使用](#命令行使用)
- [图形界面](#图形界面)
- [通信与持久化](#用户态内核态通信)
- [测试与证据边界](#测试)
- [已知限制](#已知限制)
- [故障排查](#故障排查)


## 项目状态

| 项目 | 当前状态 |
|---|---|
| 项目成员 | 汪欣雅、姜云曦、苏祎凡、刘雨芯 |
| 最终代码分支 | `step4-gui` |
| 数据平面 | IPv4、`NF_INET_POST_ROUTING`、ICMP/TCP/UDP |
| 控制平面 | `configure` + `firewall_manager` + `/dev/controlinfo` |
| 图形界面 | Python 3 + Tkinter |
| 规则与模式 | 最多 64 条有序规则；First-Hit；黑名单/白名单 |
| 项目定位 | 课程实验原型；建议在 Ubuntu 虚拟机中运行 |
| 验证状态 | 已有环境、编译、模块加载和基线记录；最终 Step 4 仍需完整端到端复测 |

## 功能概览

- 支持 IPv4、ICMP、TCP 和 UDP。
- 支持源/目的 IPv4、源/目的端口、输出接口、本地时间段、时区偏移、ICMP type/code 等匹配条件。
- 支持普通时间段和跨午夜时间段，例如 `23:00-07:00`。
- 最多保存 64 条有序规则，采用 First-Hit 策略。
- 每条规则可独立指定 `ACCEPT` 或 `DROP`。
- 支持黑名单模式和白名单模式：
  - 黑名单：未命中规则的报文默认 `ACCEPT`。
  - 白名单：未命中规则的报文默认 `DROP`。
- 支持规则添加、修改、删除、清空、列表查询和模块重载后的整表恢复。
- 用户态与内核态使用固定 ABI 的命令协议通信。
- 支持规则重复检查、相反动作冲突检查、容量检查和参数校验。
- 状态文件具有版本、结构大小和完整性校验，并使用临时文件、`fsync()` 与原子 `rename()` 保存。
- 提供结构化、限速的 `FWLOG` 内核日志和日志收集脚本。
- 提供 Python 3 + Tkinter 图形界面，支持规则增删改查、模式切换以及 JSON/CSV 导入导出。

## 四阶段实现

| 阶段 | 分支 | 主要成果 |
|---|---|---|
| Step 1 | `step1-multi-factor` | 建立固定 48 字节规则 ABI；加入时间段、输出接口、ICMP type/code；安全解析报文；增加读写锁与结构化日志 |
| Step 2 | `step2-multi-rule-kernel` | 将单规则扩展为 64 条有序规则；加入规则动作、默认动作和 First-Hit 判决 |
| Step 3 | `step3-user-kernel-comm` | 加入 16 字节命令头、七类命令、用户态规则管理器、冲突检测、事务锁、持久化和失败回滚 |
| Step 4 | `step4-gui` | 在 Step 3 后端之上加入 Tkinter 图形界面、规则表格、模式切换和 JSON/CSV 导入导出 |

## 系统架构

```mermaid
flowchart LR
    subgraph CP["控制平面：规则配置与状态管理"]
        GUI["Tkinter GUI"] --> Backend["gui/backend.py"]
        Backend --> CLI["sudo ./configure"]
        CLI --> Manager["firewall_manager.c"]
        Manager <--> State["/etc/firewall/rules.conf"]
        Manager --> Device["/dev/controlinfo"]
        Device --> Write["write_controlinfo()"]
        Write --> Rules["rule_table[64]<br/>default_action"]
    end

    subgraph DP["数据平面：报文解析与 First-Hit 判决"]
        Packet["IPv4 报文"] --> Hook["NF_INET_POST_ROUTING"]
        Hook --> Parse["parse_packet()"]
        Parse --> Match["rule_matches()"]
        Match --> Verdict["NF_ACCEPT / NF_DROP"]
        Verdict --> Log["FWLOG"]
    end

    Rules --> Match
```

GUI 不直接访问内核模块或状态文件，而是调用根目录下的 `configure`。`configure` 通过 `firewall_manager.c` 维护用户态规则副本、持久化文件和内核规则表。

### 核心设计约束

| 约束 | 实现 |
|---|---|
| 共享规则 ABI | `struct firewall_rule` 固定 48 字节，ABI 版本为 1 |
| 命令帧 | 16 字节命令头 + 命令专用载荷 |
| 规则容量 | `rule_table[64]`，有效规则保持连续 |
| 并发保护 | 报文路径使用 `read_lock_bh()`；配置路径使用 `write_lock_bh()` |
| 默认语义 | 黑名单未命中默认 `ACCEPT`；白名单未命中默认 `DROP` |
| 状态恢复 | `restore` 通过 `SYNC_STATE` 一次恢复模式和整张规则表 |

## 核心判决逻辑

```mermaid
flowchart TD
    A["IPv4 报文进入 POST_ROUTING"] --> B["安全解析 IP/TCP/UDP/ICMP 首部"]
    B --> C["获取规则表读取锁"]
    C --> D["从 rule_table[0] 开始按序扫描"]
    D --> E{"当前规则已启用，且所有启用条件都匹配？"}
    E -- 是 --> F["立即执行该规则 action"]
    E -- 否 --> G{"还有下一条规则？"}
    G -- 是 --> D
    G -- 否 --> H["执行 default_action"]
    F --> I["返回 NF_ACCEPT / NF_DROP，并记录相应 FWLOG"]
    H --> I
```

单条规则内部采用合取关系：协议、源/目的 IP、源/目的端口、时间段、时区偏移、输出接口以及 ICMP type/code 中，所有已启用条件都满足才算命中。规则之间采用 First-Hit：首条命中规则立即生效，因此规则顺序就是策略优先级。

## 代码结构

```text
Firewall/
├── Makefile
├── mod_firewall.c
├── configure.c
├── firewall_rule.h
├── firewall_manager.h
├── firewall_manager.c
├── collect_firewall_log.sh
├── gui/
│   ├── backend.py
│   ├── firewall_gui.py
│   └── rule_dialog.py
├── tests/
│   └── test_firewall_manager.c
├── docs/
│   ├── STEP1_DESIGN.md
│   └── STEP1_总体设计.docx
└── README.md
```

| 文件 | 作用 |
|---|---|
| `mod_firewall.c` | Netfilter hook、报文解析、规则匹配、命令处理和 FWLOG |
| `firewall_rule.h` | 用户态与内核态共享的规则结构、ABI、命令码和常量 |
| `firewall_manager.c/.h` | 规则校验、事务锁、持久化、回滚和字符设备通信 |
| `configure.c` | 命令行管理程序 |
| `gui/backend.py` | 将 GUI 操作映射为 `configure` 命令并解析列表输出 |
| `gui/firewall_gui.py` | 主窗口、规则表、菜单、工具栏和导入导出 |
| `gui/rule_dialog.py` | 添加/编辑规则对话框和基础输入校验 |
| `tests/test_firewall_manager.c` | 用户态规则语义与状态文件单元测试 |

## 已记录的实验环境

项目已有分阶段终端记录来自以下环境：

| 项目 | 配置 |
|---|---|
| 虚拟化平台 | VMware Workstation |
| 操作系统 | Ubuntu 22.04.1 LTS，x86_64 |
| Linux 内核 | 6.8.0-134-generic |
| GCC | 12.3.0 |
| 构建工具 | GNU Make 4.3 |
| Netfilter 挂载点 | `NF_INET_POST_ROUTING` |
| 字符设备 | `/dev/controlinfo`，主设备号 124，次设备号 0 |
| 状态文件 | `/etc/firewall/rules.conf` |

其他 Linux 环境也可能运行，但必须安装与 `uname -r` 完全匹配的内核头文件。建议始终在有快照的虚拟机中测试内核模块。

## 快速开始

### 1. 获取最终分支

```bash
git clone -b step4-gui --single-branch https://github.com/Wang-Xinya/Firewall.git
cd Firewall
```

### 2. 安装依赖

Ubuntu/Debian：

```bash
sudo apt update
sudo apt install -y \
  build-essential \
  make \
  binutils \
  libelf-dev \
  linux-headers-$(uname -r) \
  kmod \
  python3 \
  python3-tk \
  iputils-ping \
  curl \
  dnsutils
```

检查内核与头文件：

```bash
uname -r
readlink -f /lib/modules/$(uname -r)/build
gcc --version
```

### 3. 编译与单元测试

```bash
make clean
make
make test
```

编译成功后会生成：

```text
mod_firewall.ko
configure
```

`make test` 不加载内核模块，适合先验证用户态规则校验和持久化逻辑。

### 4. 加载内核模块

固定主设备号 124，加载前先检查是否被占用：

```bash
awk '$1 == 124 {print}' /proc/devices
```

无冲突时加载：

```bash
sudo rm -f /dev/controlinfo
sudo insmod ./mod_firewall.ko log_accept=0
```

检查模块、设备号和日志：

```bash
lsmod | grep '^mod_firewall'
awk '$1 == 124 {print}' /proc/devices
sudo dmesg | grep FWLOG | tail -n 20
```

管理程序会在需要时创建 `/dev/controlinfo`。也可以手动创建：

```bash
sudo mknod /dev/controlinfo c 124 0
sudo chmod 600 /dev/controlinfo
```

### 5. 恢复持久化状态

模块重新加载后，内核中的规则表为空。执行：

```bash
sudo ./configure restore
```

如果状态文件不存在，系统使用空规则表和黑名单默认模式。

### 6. 启动图形界面

先缓存当前终端的 `sudo` 凭据，再以普通用户启动 GUI：

```bash
sudo -v
python3 gui/firewall_gui.py
```

`backend.py` 会自动执行 `sudo ./configure ...`。不建议把整个 GUI 长时间以 root 身份运行。

## 命令行使用

查看帮助：

```bash
./configure --help
```

主要命令：

```text
sudo ./configure add [规则参数]
sudo ./configure update INDEX [规则参数]
sudo ./configure delete INDEX
sudo ./configure flush
sudo ./configure mode blacklist|whitelist
sudo ./configure restore
sudo ./configure list
```

为了兼容早期版本，直接以规则选项开头也按 `add` 处理：

```bash
sudo ./configure -p tcp -n 443 -a drop
```

### 规则参数

| 参数 | 含义 |
|---|---|
| `-p any\|ping\|icmp\|tcp\|udp` | 协议；省略表示任意协议 |
| `-x IPv4` | 源 IPv4 地址 |
| `-y IPv4` | 目的 IPv4 地址 |
| `-m PORT` | TCP/UDP 源端口，范围 1—65535 |
| `-n PORT` | TCP/UDP 目的端口，范围 1—65535 |
| `-s HH:MM` | 本地时间段开始时间 |
| `-e HH:MM` | 本地时间段结束时间 |
| `-z MINUTES` | 相对 UTC 的分钟偏移，范围 -1440—1440；默认取当前本地偏移 |
| `-i IFACE` | 输出接口，例如 `ens33` |
| `-T TYPE` | ICMP type，范围 0—255 |
| `-C CODE` | ICMP code，范围 0—255 |
| `-a accept\|drop` | 规则动作；默认 `drop` |

注意：

- `-s` 和 `-e` 必须同时出现。
- 时间段支持跨午夜，例如 `23:00-07:00`。
- 端口参数只能与显式的 `-p tcp` 或 `-p udp` 一起使用。
- ICMP type/code 只能与显式的 `-p icmp` 一起使用。
- 被省略的匹配字段表示“任意”。
- 规则按编号从小到大匹配，第一条命中规则立即生效。

### 常用示例

丢弃所有 ICMP Echo Request：

```bash
sudo ./configure add -p icmp -T 8 -C 0 -a drop
```

丢弃发往 `8.8.8.8` 的 ICMP Echo Request：

```bash
sudo ./configure add -p icmp -y 8.8.8.8 -T 8 -C 0 -a drop
```

在 `ens33` 上丢弃目的端口为 TCP 443 的报文：

```bash
sudo ./configure add -p tcp -n 443 -i ens33 -a drop
```

每天 23:00 至次日 07:00 丢弃 UDP 53：

```bash
sudo ./configure add \
  -p udp \
  -n 53 \
  -s 23:00 \
  -e 07:00 \
  -a drop
```

查看、修改和删除规则：

```bash
sudo ./configure list
sudo ./configure update 0 -p tcp -n 443 -a accept
sudo ./configure delete 0
```

删除规则后，后续规则会向前移动并重新编号。

清空规则并恢复默认放行：

```bash
sudo ./configure flush
sudo ./configure mode blacklist
```

### 黑名单与白名单

黑名单模式下，未命中规则的报文默认允许：

```bash
sudo ./configure mode blacklist
sudo ./configure add -p tcp -n 443 -a drop
```

白名单模式下，未命中规则的报文默认拒绝：

```bash
sudo ./configure mode whitelist
sudo ./configure add -p udp -n 53 -a accept
```

切换为白名单前，应先添加必要的放行规则，避免实验虚拟机失去网络访问。

## 图形界面

GUI 主窗口提供：

- 添加、编辑、删除和清空规则。
- 刷新规则列表。
- 黑名单/白名单切换。
- 当前模式和规则数量显示。
- `ACCEPT` 与 `DROP` 规则的不同背景色。
- JSON/CSV 批量导入和导出。
- 后端失败信息对话框。

规则编辑对话框提供协议、IP、端口、动作、输出接口、ICMP type/code、时间段和 UTC 偏移输入。

### JSON 示例

```json
[
  {
    "protocol": "tcp",
    "src_ip": "0.0.0.0",
    "dst_ip": "8.8.8.8",
    "src_port": 0,
    "dst_port": 443,
    "action": "drop",
    "iface": "ens33",
    "icmp_type": 0,
    "icmp_code": 0,
    "start_time": "08:00",
    "end_time": "12:00"
  }
]
```

导入是在现有规则表末尾逐条添加，不会自动清空旧规则。重复规则、相反动作冲突、非法字段和超过 64 条的内容会被后端拒绝。

## 用户态—内核态通信

`firewall_rule.h` 同时被用户态和内核态包含：

- `firewall_rule` 固定为 48 字节。
- `firewall_cmd_header` 固定为 16 字节。
- 每个命令都携带 ABI 版本、命令码、载荷长度和保留字段。
- 支持 `ADD_RULE`、`DEL_RULE`、`UPDATE_RULE`、`FLUSH_RULES`、`TOGGLE_MODE`、`SET_MODE` 和 `SYNC_STATE`。
- `SYNC_STATE` 一次同步默认动作、规则数量和最多 64 条规则。

内核写入入口会校验 ABI、命令、载荷长度、总写入长度、规则字段和表容量。用户态在发送命令前也会进行相同语义的校验。

## 状态文件与事务

默认状态文件：

```text
/etc/firewall/rules.conf
```

状态管理包含以下保护：

- 版本、规则结构大小和规则上限检查。
- 状态内容完整性校验。
- `0600` 文件权限。
- `O_NOFOLLOW` 和文件/目录所有者检查。
- 管理事务使用 `flock()` 独占锁。
- 临时文件写入、`fsync()`、原子 `rename()` 和父目录同步。
- 文件或内核操作失败时尝试恢复旧文件和旧内核状态。

`FIREWALL_STATE_PATH` 可供非特权单元测试使用；以 root 权限执行时，代码会禁止把状态文件重定向到非默认位置。

## 日志

实时查看：

```bash
sudo dmesg -w | grep --line-buffered FWLOG
```

模块管理事件示例：

```text
FWLOG event=module_loaded hook=POST_ROUTING major=124 abi=1
FWLOG event=rule_added index=0
FWLOG event=rule_updated index=0
FWLOG event=rule_deleted index=0
FWLOG event=rules_flushed
FWLOG event=mode_changed default_action=DROP
FWLOG event=state_synchronized
```

报文判决日志包含动作、原因、协议、源/目的地址与端口、输出接口、本地时间、ICMP type/code 和分片标记。

默认不记录未命中规则后被放行的报文。调试时可加载：

```bash
sudo insmod ./mod_firewall.ko log_accept=1
```

也可在模块已加载时切换：

```bash
echo 1 | sudo tee /sys/module/mod_firewall/parameters/log_accept
```

保存日志：

```bash
sudo chmod +x ./collect_firewall_log.sh
sudo ./collect_firewall_log.sh
```

默认写入 `/var/log/firewall.log`，也可以把目标路径作为脚本第一个参数。

## 测试

### 证据边界

为了避免把“源码已实现”误写成“最终环境已经实测通过”，当前证据分为三层：

| 层级 | 当前证据 | 可得结论 |
|---|---|---|
| 已有终端记录 | Ubuntu/内核/GCC 信息、编译、模块加载、设备注册、`module_loaded` 日志、无规则网络基线 | 可以确认基础构建与内核入口曾在项目虚拟机中正常工作 |
| 仓库自带测试 | `tests/test_firewall_manager.c` 及 `make test` 目标 | 可以复测用户态校验、状态文件往返和损坏检测；不等价于内核端到端测试 |
| 最终集成验收 | Step 4 的 CLI、内核、持久化、GUI 与真实流量联动 | 尚需在提交前统一复跑并保存截图/日志，不应仅凭源码宣称全部通过 |

### 用户态自动测试

```bash
make test
```

当前单元测试覆盖：

- 新状态默认为黑名单模式。
- 合法 TCP 规则校验。
- 未启用字段不影响规则匹配身份。
- 规则动作不属于匹配条件。
- ICMP 规则错误携带 TCP/UDP 端口时被拒绝。
- 状态保存与读取往返。
- 有空洞的规则表被拒绝。
- 状态文件被修改后完整性检查失败。

测试通过时输出：

```text
firewall_manager tests passed
```

### 推荐的内核集成测试

建议在两个终端中测试：一个终端观察 `FWLOG`，另一个终端执行配置和业务流量。

至少覆盖：

1. 无规则时的网络基线。
2. ICMP、TCP、UDP 的匹配与不匹配流量。
3. IP、端口、接口、时间段和 ICMP type/code 组合匹配。
4. 跨午夜时间段。
5. First-Hit 规则顺序。
6. 黑名单与白名单默认动作。
7. 重复规则、相反动作冲突和第 65 条规则。
8. 规则增删改查和 `flush`。
9. 模块卸载、重载和 `restore`。
10. 状态文件损坏时的拒绝恢复。
11. GUI 的添加、编辑、删除、模式切换和导入导出。

已有分阶段终端记录确认了环境、编译、模块加载、设备注册、`module_loaded` 日志和无规则网络基线。最终 Step 4 仍建议在提交前按上述矩阵重新执行完整端到端测试并保存截图。

## 已知限制

- 目前只处理 IPv4 的 `NF_INET_POST_ROUTING`，不支持 IPv6、CIDR、端口范围、连接状态或其他 Netfilter 链。
- 规则上限固定为 64，内核按顺序线性扫描；GUI 暂无显式插入和拖拽排序。
- 字符设备主设备号固定为 124，可能与其他驱动冲突。
- GUI 后端通过 `sudo` 子进程和 `configure list` 文本输出工作，尚未使用结构化 API。
- `configure list` 的主表只固定输出协议、IP、端口、时间、接口和动作；ICMP type/code 与时区偏移附加在行尾。当前 GUI 解析器不会完整回读这些附加字段，因此通过 GUI 编辑或导出包含这些字段的现有规则时可能丢失信息。此类规则建议使用 CLI 管理。
- GUI 把 ICMP type/code 的数值 `0` 作为“未启用”处理，无法通过 GUI 表达真正的 ICMP type 0 或 code 0 启用状态；CLI 的 `-T 0`、`-C 0` 可以正确表达。
- GUI 解析出的通配 IP 为 `any`，而编辑对话框以 `0.0.0.0` 表示通配；编辑含通配 IP 的现有规则前应改为 `0.0.0.0`。
- JSON/CSV 导入导出是基础功能，当前不能保证所有可选字段无损往返。
- 自动测试主要覆盖用户态管理器，尚未建立内核模块、GUI、并发、性能和异常命令的 CI。
- `mod_firewall.c` 中模块描述和版本字符串仍保留 Step 2/2.0 文案，不影响实际 Step 4 功能，但发布正式版本前应同步更新。

## 故障排查

### 内核头文件缺失

```bash
sudo apt install -y linux-headers-$(uname -r)
```

### `vermagic` 不匹配

```bash
modinfo ./mod_firewall.ko | grep vermagic
uname -r
sudo dmesg | tail -n 30
```

重新安装当前内核头文件后执行 `make clean && make`。启用 Secure Boot 时，未签名模块也可能被拒绝。

### 主设备号 124 已占用

```bash
awk '$1 == 124 {print}' /proc/devices
```

如加载前已有输出，需要修改用户态与内核态共享的设备号并保持两端一致，或改为动态分配设备号。

### `configure` 提示权限不足

状态文件和字符设备通常只允许 root 访问：

```bash
sudo ./configure list
```

### 配置后网络不可用

在虚拟机控制台执行：

```bash
sudo ./configure flush
sudo ./configure mode blacklist
sudo rmmod mod_firewall
sudo rm -f /dev/controlinfo
```

不要在缺少虚拟机控制台或快照的远程机器上直接测试白名单默认拒绝模式。

## 安全卸载

实验结束时：

```bash
sudo ./configure flush
sudo ./configure mode blacklist
sudo rmmod mod_firewall
sudo rm -f /dev/controlinfo
```

如需同时清除持久化策略，请确认已不再需要恢复后，再单独备份或删除 `/etc/firewall/rules.conf`。
