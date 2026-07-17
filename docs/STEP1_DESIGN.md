# Step 1 总体设计

## 功能

在原有单条黑名单规则 Demo 的基础上扩展检查和控制要素，并优化报文过滤日志：

1. 保留协议、源/目的 IPv4、TCP/UDP 源/目的端口匹配；
2. 新增本地时间段匹配，支持跨午夜区间；
3. 新增输出网络接口匹配；
4. 新增 ICMP type/code 子类型匹配；
5. 完整记录被丢弃或可选记录被放行报文的关键信息；
6. 保持单条规则与黑名单语义，为 Step 2 的多规则表扩展提供统一数据结构。

## 结构

1. 共享规则定义层：`firewall_rule.h`；
2. 用户态配置层：`configure.c`；
3. 字符设备通信层：`/dev/controlinfo`；
4. 内核过滤层：`mod_firewall.c`；
5. 日志输出与持久化层：`FWLOG` + `collect_firewall_log.sh`。

## 技术实现

### 1. 规则数据结构

将 Demo 中的多个全局规则变量封装为 `struct firewall_rule`。结构体包含 ABI 版本、启用标志、协议、源/目的 IP、源/目的端口、时间段开关及起止分钟、时区偏移、输出接口名称、ICMP type/code 及其启用标志。

用户态与内核态包含同一个头文件，避免人工拼接固定字节导致的字段偏移和类型不一致。

### 2. 用户态参数解析

`configure` 使用 `getopt()` 解析：

- `-p` 协议；
- `-x/-y` 源/目的 IPv4；
- `-m/-n` 源/目的端口；
- `-s/-e` 时间段；
- `-z` UTC 分钟偏移；
- `-i` 输出接口；
- `-T/-C` ICMP type/code。

对 IPv4、端口、时间、接口长度以及协议与端口/ICMP 参数组合进行校验。

### 3. 用户态—内核态通信

用户态通过 `/dev/controlinfo` 向内核写入完整规则结构。内核 `write_controlinfo()` 检查写入长度和 ABI 版本，使用 `copy_from_user()` 拷贝规则，并在写锁保护下原子替换当前规则。零长度写入表示关闭过滤。

### 4. Netfilter 过滤

内核模块在 `NF_INET_POST_ROUTING` 注册 hook。hook 对规则进行快照后按以下顺序匹配：

1. 过滤是否启用；
2. IPv4 头有效性；
3. 协议；
4. 源/目的 IPv4；
5. 时间段；
6. 输出接口；
7. TCP/UDP 端口或 ICMP type/code。

所有启用字段均匹配时返回 `NF_DROP`，任一字段不匹配则返回 `NF_ACCEPT`。

### 5. 时间与接口

当前 UTC 时间根据规则内的时区偏移换算成本地分钟数。普通区间使用 `start <= now <= end`；跨午夜区间使用 `now >= start || now <= end`。

由于 hook 位于 POST_ROUTING，输出接口通过 `state->out->name` 获取并与规则接口名比较。

### 6. 报文解析与并发

使用 `skb_header_pointer()` 读取 IPv4、TCP、UDP、ICMP 头，避免直接对非线性 skb 进行不安全指针运算。规则更新使用写锁，报文处理使用读锁复制规则快照，缩短持锁时间。

### 7. 日志

结构化日志统一使用 `FWLOG` 前缀，记录动作、原因、协议、源/目的地址与端口、输出接口、本地时间、ICMP type/code 和分片状态。日志使用限速输出，默认仅记录 DROP；`log_accept=1` 时可记录 ACCEPT。内核 hook 不直接写普通文件，由用户态脚本收集到 `/var/log/firewall.log`。

## 逻辑处理说明

```text
用户执行 configure
        ↓
解析并校验参数，构造 firewall_rule
        ↓
write(/dev/controlinfo, &rule, sizeof(rule))
        ↓
内核校验长度和 ABI，在写锁下更新当前规则
        ↓
报文到达 NF_INET_POST_ROUTING
        ↓
复制规则快照并解析报文头
        ↓
协议/IP/时间/接口/端口或 ICMP 子类型逐项匹配
        ↓
全部匹配：NF_DROP + FWLOG
任一不匹配：NF_ACCEPT（可选 FWLOG）
```

当前版本仍是单条黑名单规则。Step 2 可在该结构上将 `current_rule` 扩展为规则数组，并增加 `action`、`enabled`、`default_action` 等字段。

## 接口设计

### 命令行接口

```text
sudo ./configure
sudo ./configure [options]
```

主要选项：`-p -x -y -m -n -s -e -z -i -T -C -h`。

### 字符设备接口

- 路径：`/dev/controlinfo`；
- 类型：字符设备；
- 主/次设备号：124/0；
- 写入完整规则结构：配置或替换当前规则；
- 零长度写入：关闭过滤。

### 模块参数接口

- `log_accept=0`：默认，仅记录 DROP；
- `log_accept=1`：同时记录 ACCEPT，主要用于调试。

## 出错处理设计

1. 非法 IPv4、端口、时间、ICMP type/code：用户态拒绝配置并给出提示；
2. 只设置时间起点或终点：拒绝配置；
3. TCP/UDP 端口与 ICMP 协议错误组合：拒绝配置；
4. 接口名过长：拒绝配置；
5. 设备文件无法创建或打开：输出系统错误并退出；
6. 写入长度与规则结构不一致：内核返回错误；
7. ABI 版本不一致：内核拒绝规则；
8. `copy_from_user()` 失败：保留旧规则并返回错误；
9. IP 头或传输层头不完整：安全放行，不进行越界访问；
10. 内核模块与当前内核版本不匹配：通过 `vermagic` 和 `dmesg` 定位；
11. 主设备号 124 被占用：模块初始化失败并输出日志；
12. 过滤导致网络中断：零参数执行 `configure` 或卸载模块恢复。

## Q&A

### Q1：为什么选择 POST_ROUTING？

沿用 Demo 的实现点，可以检查所有即将从本机网卡发出的 IPv4 报文，并能获得确定的输出接口。

### Q2：为什么时间规则要保存 UTC 偏移？

内核时间以 UTC 为基础，显式保存偏移后可以稳定换算规则所使用的本地时间，并支持不同运行环境。

### Q3：为什么不在 hook 中直接写日志文件？

Netfilter hook 位于内核报文处理路径，直接执行文件 I/O 可能睡眠或阻塞。更安全的方式是使用内核日志，再由用户态程序异步持久化。

### Q4：为什么默认不记录 ACCEPT？

正常放行报文数量远高于丢弃报文，全部记录会造成日志洪泛并影响性能，因此仅在调试时开启。

### Q5：这部分怎样与 Step 2 衔接？

Step 1 提供统一、可扩展的 `firewall_rule`、匹配函数和日志函数。Step 2 可将单条规则替换为受读写锁保护的规则表，按 First Hit 遍历并增加 action/default_action，而无需重写各匹配要素。
