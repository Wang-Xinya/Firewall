# Demo 运行与测试

需要先准备好 ubuntu22.04 虚拟机

## 1. 编译环境准备
```bash
sudo apt update
sudo apt install build-essential
sudo apt install curl
```

## 2. 编译

1. 编译**内核模块**

```bash
make
```
注：若出现 gcc 版本报错：
```bash
sudo apt update
sudo apt install gcc-12 g++-12
sudo update-alternatives --install /usr/bin/gcc gcc /usr/bin/gcc-12 60
sudo update-alternatives --install /usr/bin/g++ g++ /usr/bin/g++-12 60
```
重新检查版本：
```bash
gcc --version
```
输出的第一行应该显示 gcc-12 的版本号（如 12.3.0）

2. 安装内核模块
```bash
sudo insmod mod_firewall.ko
```
验证模块已加载：
```bash
lsmod | grep mod_firewall
```

3. 编译**规则配置程序**
```bash
gcc -o configure configure.c
```

## 3. 运行

开两个终端便于观察

- 终端1:（查看内核模块运行时的printk输出信息）
```bash
sudo dmesg -w
```

- 终端2：
先检查当前网络连通性（确保能上网）：
```bash
ping -c 3 8.8.8.8
```
确认能通
现在配置一条禁止所有TCP流量的规则（因为未指定IP和端口，默认匹配所有）：
```bash
sudo ./configure -p tcp
```
配置后，尝试访问任何网站（如百度）：
```bash
curl -m 3 www.baidu.com
```
由于TCP被阻断，curl 会超时或报错（如 Connection timed out）
此时回到终端1，应该看到类似"A TCP packet is denied!"的输出，即为成功

卸载模块，恢复正常网络：
```bash
sudo rmmod mod_firewall
```
回到终端1，会看到 CleanUp 打印
再次 curl www.baidu.com，应能正常访问（网络恢复）