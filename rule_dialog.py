#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
规则添加/编辑对话框
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Dict, Optional
import re


class RuleDialog:
    """规则编辑对话框"""

    def __init__(self, parent, title: str, existing_rule: Optional[Dict] = None):
        self.parent = parent
        self.result = None

        self.dialog = tk.Toplevel(parent)
        self.dialog.title(title)
        self.dialog.geometry("500x580")
        self.dialog.resizable(False, False)
        self.dialog.transient(parent)
        self.dialog.grab_set()

        self._build_form()
        if existing_rule:
            self._fill_form(existing_rule)

        self.dialog.wait_window()

    def _build_form(self):
        frame = ttk.Frame(self.dialog, padding=15)
        frame.pack(fill=tk.BOTH, expand=True)

        row = 0

        # 协议
        ttk.Label(frame, text="协议:").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.protocol_var = tk.StringVar(value="tcp")
        ttk.Combobox(frame, textvariable=self.protocol_var,
                     values=["any", "icmp", "tcp", "udp"], width=10)\
            .grid(row=row, column=1, sticky=tk.W, pady=3, padx=5)
        row += 1

        # 源IP
        ttk.Label(frame, text="源IP:").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.src_ip_var = tk.StringVar(value="0.0.0.0")
        ttk.Entry(frame, textvariable=self.src_ip_var, width=20)\
            .grid(row=row, column=1, sticky=tk.W, pady=3, padx=5)
        ttk.Label(frame, text="(0.0.0.0表示任意)").grid(row=row, column=2, sticky=tk.W, pady=3, padx=5)
        row += 1

        # 目的IP
        ttk.Label(frame, text="目的IP:").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.dst_ip_var = tk.StringVar(value="0.0.0.0")
        ttk.Entry(frame, textvariable=self.dst_ip_var, width=20)\
            .grid(row=row, column=1, sticky=tk.W, pady=3, padx=5)
        ttk.Label(frame, text="(0.0.0.0表示任意)").grid(row=row, column=2, sticky=tk.W, pady=3, padx=5)
        row += 1

        # 源端口
        ttk.Label(frame, text="源端口:").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.src_port_var = tk.StringVar(value="0")
        ttk.Entry(frame, textvariable=self.src_port_var, width=10)\
            .grid(row=row, column=1, sticky=tk.W, pady=3, padx=5)
        ttk.Label(frame, text="(0表示任意)").grid(row=row, column=2, sticky=tk.W, pady=3, padx=5)
        row += 1

        # 目的端口
        ttk.Label(frame, text="目的端口:").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.dst_port_var = tk.StringVar(value="0")
        ttk.Entry(frame, textvariable=self.dst_port_var, width=10)\
            .grid(row=row, column=1, sticky=tk.W, pady=3, padx=5)
        ttk.Label(frame, text="(0表示任意)").grid(row=row, column=2, sticky=tk.W, pady=3, padx=5)
        row += 1

        # 动作
        ttk.Label(frame, text="动作:").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.action_var = tk.StringVar(value="drop")
        action_frame = ttk.Frame(frame)
        action_frame.grid(row=row, column=1, sticky=tk.W, pady=3, padx=5, columnspan=2)
        ttk.Radiobutton(action_frame, text="允许 (accept)", variable=self.action_var, value="accept")\
            .pack(side=tk.LEFT, padx=5)
        ttk.Radiobutton(action_frame, text="拒绝 (drop)", variable=self.action_var, value="drop")\
            .pack(side=tk.LEFT, padx=5)
        row += 1

        # 网络接口
        ttk.Label(frame, text="网络接口:").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.iface_var = tk.StringVar(value="")
        ttk.Entry(frame, textvariable=self.iface_var, width=15)\
            .grid(row=row, column=1, sticky=tk.W, pady=3, padx=5)
        ttk.Label(frame, text="(留空表示任意)").grid(row=row, column=2, sticky=tk.W, pady=3, padx=5)
        row += 1

        # ICMP type
        ttk.Label(frame, text="ICMP type:").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.icmp_type_var = tk.StringVar(value="0")
        ttk.Entry(frame, textvariable=self.icmp_type_var, width=10)\
            .grid(row=row, column=1, sticky=tk.W, pady=3, padx=5)
        ttk.Label(frame, text="(0表示任意)").grid(row=row, column=2, sticky=tk.W, pady=3, padx=5)
        row += 1

        # ICMP code
        ttk.Label(frame, text="ICMP code:").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.icmp_code_var = tk.StringVar(value="0")
        ttk.Entry(frame, textvariable=self.icmp_code_var, width=10)\
            .grid(row=row, column=1, sticky=tk.W, pady=3, padx=5)
        ttk.Label(frame, text="(0表示任意)").grid(row=row, column=2, sticky=tk.W, pady=3, padx=5)
        row += 1

        # 时间段
        ttk.Label(frame, text="时间段:").grid(row=row, column=0, sticky=tk.W, pady=3)
        time_frame = ttk.Frame(frame)
        time_frame.grid(row=row, column=1, sticky=tk.W, pady=3, padx=5, columnspan=2)
        ttk.Label(time_frame, text="开始 (HH:MM):").pack(side=tk.LEFT)
        self.start_time_var = tk.StringVar(value="")
        ttk.Entry(time_frame, textvariable=self.start_time_var, width=6).pack(side=tk.LEFT, padx=2)
        ttk.Label(time_frame, text="结束:").pack(side=tk.LEFT, padx=(10, 0))
        self.end_time_var = tk.StringVar(value="")
        ttk.Entry(time_frame, textvariable=self.end_time_var, width=6).pack(side=tk.LEFT, padx=2)
        ttk.Label(time_frame, text="(留空不限)").pack(side=tk.LEFT, padx=5)
        row += 1

        # 时区偏移
        ttk.Label(frame, text="UTC偏移(分钟):").grid(row=row, column=0, sticky=tk.W, pady=3)
        self.tz_offset_var = tk.StringVar(value="")
        ttk.Entry(frame, textvariable=self.tz_offset_var, width=8)\
            .grid(row=row, column=1, sticky=tk.W, pady=3, padx=5)
        ttk.Label(frame, text="(留空自动使用本地偏移)").grid(row=row, column=2, sticky=tk.W, pady=3, padx=5)
        row += 1

        # 按钮
        btn_frame = ttk.Frame(frame)
        btn_frame.grid(row=row, column=0, columnspan=3, pady=20)
        ttk.Button(btn_frame, text="确定", command=self._on_ok).pack(side=tk.LEFT, padx=10)
        ttk.Button(btn_frame, text="取消", command=self._on_cancel).pack(side=tk.LEFT, padx=10)

    def _fill_form(self, rule: Dict):
        self.protocol_var.set(rule.get("protocol", "tcp"))
        self.src_ip_var.set(rule.get("src_ip", "0.0.0.0"))
        self.dst_ip_var.set(rule.get("dst_ip", "0.0.0.0"))
        self.src_port_var.set(str(rule.get("src_port", 0)))
        self.dst_port_var.set(str(rule.get("dst_port", 0)))
        self.action_var.set(rule.get("action", "drop").lower())
        self.iface_var.set(rule.get("iface", ""))
        self.icmp_type_var.set(str(rule.get("icmp_type", 0)))
        self.icmp_code_var.set(str(rule.get("icmp_code", 0)))
        time_str = rule.get("time", "")
        if time_str and "-" in time_str:
            parts = time_str.split('-')
            if len(parts) == 2:
                self.start_time_var.set(parts[0].strip())
                self.end_time_var.set(parts[1].strip())

    def _get_params(self) -> Dict:
        params = {
            "protocol": self.protocol_var.get(),
            "src_ip": self.src_ip_var.get().strip(),
            "dst_ip": self.dst_ip_var.get().strip(),
            "src_port": int(self.src_port_var.get() or 0),
            "dst_port": int(self.dst_port_var.get() or 0),
            "action": self.action_var.get(),
            "iface": self.iface_var.get().strip(),
            "icmp_type": int(self.icmp_type_var.get() or 0),
            "icmp_code": int(self.icmp_code_var.get() or 0),
        }
        start = self.start_time_var.get().strip()
        end = self.end_time_var.get().strip()
        if start and end:
            params["start_time"] = start
            params["end_time"] = end
        tz = self.tz_offset_var.get().strip()
        if tz:
            params["tz_offset"] = int(tz)
        return params

    def _on_ok(self):
        # 校验端口和ICMP字段为数字
        try:
            int(self.src_port_var.get() or 0)
            int(self.dst_port_var.get() or 0)
            int(self.icmp_type_var.get() or 0)
            int(self.icmp_code_var.get() or 0)
        except ValueError:
            messagebox.showerror("输入错误", "端口和ICMP字段必须是数字")
            return

        # 校验IP格式
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        src = self.src_ip_var.get().strip()
        dst = self.dst_ip_var.get().strip()
        if src and src != "0.0.0.0" and not re.match(ip_pattern, src):
            messagebox.showerror("输入错误", "源IP格式无效")
            return
        if dst and dst != "0.0.0.0" and not re.match(ip_pattern, dst):
            messagebox.showerror("输入错误", "目的IP格式无效")
            return

        # 校验时间段格式
        start = self.start_time_var.get().strip()
        end = self.end_time_var.get().strip()
        if start or end:
            if not (start and end):
                messagebox.showerror("输入错误", "时间段必须同时指定开始和结束")
                return
            time_pattern = r'^([0-1]?[0-9]|2[0-3]):[0-5][0-9]$'
            if not re.match(time_pattern, start) or not re.match(time_pattern, end):
                messagebox.showerror("输入错误", "时间段格式应为 HH:MM，例如 08:00")
                return

        self.result = self._get_params()
        self.dialog.destroy()

    def _on_cancel(self):
        self.dialog.destroy()
        