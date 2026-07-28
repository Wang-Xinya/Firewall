#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
后端通信层：封装对 configure 命令行工具的调用
"""

import subprocess
import re
import os
from typing import List, Dict, Tuple, Optional


class FirewallBackend:
    """与 configure 程序交互，提供规则管理接口"""

    def __init__(self, working_dir: str = None):
        if working_dir is None:
            self.base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        else:
            self.base_dir = working_dir
        self.cmd_path = os.path.join(self.base_dir, "configure")
        if not os.path.exists(self.cmd_path):
            raise FileNotFoundError(f"configure 未找到: {self.cmd_path}，请先编译")

    def _run(self, args: List[str]) -> Tuple[bool, str]:
        """执行 configure 命令，自动添加 sudo"""
        cmd = ["sudo", self.cmd_path] + args
        try:
            proc = subprocess.run(
                cmd,
                cwd=self.base_dir,
                capture_output=True,
                text=True,
                timeout=10
            )
            if proc.returncode == 0:
                return True, proc.stdout.strip()
            else:
                err = proc.stderr.strip() or proc.stdout.strip()
                return False, err or f"命令执行失败 (返回码 {proc.returncode})"
        except subprocess.TimeoutExpired:
            return False, "操作超时"
        except Exception as e:
            return False, f"错误: {str(e)}"

    def add_rule(self, params: Dict) -> Tuple[bool, str]:
        """添加规则"""
        args = ["add"] + self._params_to_args(params)
        return self._run(args)

    def update_rule(self, index: int, params: Dict) -> Tuple[bool, str]:
        """更新规则"""
        args = ["update", str(index)] + self._params_to_args(params)
        return self._run(args)

    def delete_rule(self, index: int) -> Tuple[bool, str]:
        """删除规则"""
        return self._run(["delete", str(index)])

    def flush_rules(self) -> Tuple[bool, str]:
        """清空所有规则"""
        return self._run(["flush"])

    def set_mode(self, mode: str) -> Tuple[bool, str]:
        """设置模式: blacklist 或 whitelist"""
        return self._run(["mode", mode])

    def list_rules(self) -> Tuple[bool, List[Dict]]:
        """获取规则列表"""
        success, output = self._run(["list"])
        if not success:
            return False, []
        rules = self._parse_list_output(output)
        return True, rules

    def get_current_mode(self) -> str:
        """获取当前模式"""
        success, output = self._run(["list"])
        if not success:
            return "blacklist"
        for line in output.splitlines():
            if line.startswith("Mode:"):
                parts = line.split()
                if len(parts) >= 2:
                    mode = parts[1].strip().lower()
                    if mode in ("blacklist", "whitelist"):
                        return mode
        return "blacklist"

    def _params_to_args(self, params: Dict) -> List[str]:
        """将参数字典转换为命令行参数"""
        args = []
        mapping = {
            "protocol": "-p",
            "src_ip": "-x",
            "dst_ip": "-y",
            "src_port": "-m",
            "dst_port": "-n",
            "start_time": "-s",
            "end_time": "-e",
            "tz_offset": "-z",
            "iface": "-i",
            "icmp_type": "-T",
            "icmp_code": "-C",
            "action": "-a",
        }
        for key, opt in mapping.items():
            value = params.get(key)
            if value is not None and value != "" and value != 0 and value != "any":
                if key == "protocol":
                    proto_map = {0: "any", 1: "icmp", 6: "tcp", 17: "udp"}
                    value = proto_map.get(value, str(value))
                elif key == "action":
                    value = value.lower()
                args.extend([opt, str(value)])
        return args

    def _parse_list_output(self, output: str) -> List[Dict]:
        """解析 configure list 的输出表格"""
        rules = []
        lines = output.splitlines()
        header_found = False

        for line in lines:
            if re.match(r'\s*ID\s+PROTO\s+SOURCE', line):
                header_found = True
                break

        if not header_found:
            return []

        for line in lines:
            if line.strip().startswith("Rules:"):
                break
            if not line.strip() or not re.match(r'\s*\d+\s+', line):
                continue
            parts = re.split(r'\s+', line.strip())
            if len(parts) < 8:
                continue

            rule = {
                "id": int(parts[0]),
                "protocol": parts[1],
                "src_ip": parts[2],
                "dst_ip": parts[3],
                "src_port": parts[4] if parts[4] != "any" else 0,
                "dst_port": parts[5] if parts[5] != "any" else 0,
                "time": parts[6] if parts[6] != "any" else "",
                "iface": parts[7] if parts[7] != "any" else "",
                "action": parts[8] if len(parts) > 8 else "DROP",
            }
            rules.append(rule)
        return rules
    