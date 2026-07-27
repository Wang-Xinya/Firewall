# 防火墙图形化管理界面 (Step4)

## 概述

本目录包含防火墙系统的图形化管理界面 (GUI)，基于 Python 3 + Tkinter 实现。

该 GUI 作为 `configure` 命令行工具的图形化前端，通过调用 Step3 已实现的用户态管理接口，提供对内核防火墙模块的图形化配置能力。GUI 不直接与内核或持久化文件交互，所有操作均通过 `sudo ./configure` 命令完成。

---

## 文件说明

| 文件 | 说明 |
|------|------|
| `firewall_gui.py` | 主窗口程序，程序入口 |
| `backend.py` | 后端通信层，封装对 `configure` 命令的调用 |
| `rule_dialog.py` | 规则添加/编辑对话框 |
| `README_GUI.md` | 本说明文件 |

---

## 运行前提

### 1. 编译 `configure` 程序

确保项目根目录下的 `configure` 已编译：

```bash
cd /path/to/Firewall
make clean && make

### 2. 加载内核模块
bash
sudo insmod ./mod_firewall.ko log_accept=0 
3. 安装 Python 依赖
GUI 使用 Python 标准库，无需额外安装依赖包。Tkinter 通常随 Python 一起安装，若未安装：

bash
# Ubuntu/Debian
sudo apt install python3-tk

# 其他系统请参考对应包管理器
启动 GUI
bash
cd gui
sudo python3 firewall_gui.py
注意：所有操作都需要 root 权限，因为 configure 命令需要 sudo。如果不想每次都输入密码，可配置 sudo 的 NOPASSWD 选项，或使用 pkexec。