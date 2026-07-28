#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
防火墙图形化管理界面 - 主窗口
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import json
import csv
from backend import FirewallBackend
from rule_dialog import RuleDialog


class FirewallGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("包过滤防火墙配置管理")
        self.root.geometry("1050x600")
        self.root.resizable(True, True)

        self.backend = FirewallBackend()
        self.selected_id = None

        self._build_menu()
        self._build_toolbar()
        self._build_table()
        self._build_statusbar()
        self.refresh_rules()

    def _build_menu(self):
        menubar = tk.Menu(self.root)

        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="导入规则 (JSON/CSV)", command=self.import_rules)
        file_menu.add_command(label="导出规则 (JSON/CSV)", command=self.export_rules)
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=self.root.quit)
        menubar.add_cascade(label="文件", menu=file_menu)

        rule_menu = tk.Menu(menubar, tearoff=0)
        rule_menu.add_command(label="添加规则", command=self.add_rule)
        rule_menu.add_command(label="编辑规则", command=self.edit_rule)
        rule_menu.add_command(label="删除规则", command=self.delete_rule)
        rule_menu.add_command(label="清空所有规则", command=self.flush_rules)
        menubar.add_cascade(label="规则", menu=rule_menu)

        mode_menu = tk.Menu(menubar, tearoff=0)
        mode_menu.add_command(label="切换为黑名单", command=lambda: self.set_mode("blacklist"))
        mode_menu.add_command(label="切换为白名单", command=lambda: self.set_mode("whitelist"))
        menubar.add_cascade(label="模式", menu=mode_menu)

        self.root.config(menu=menubar)

    def _build_toolbar(self):
        toolbar = ttk.Frame(self.root)
        toolbar.pack(side=tk.TOP, fill=tk.X, padx=5, pady=5)

        ttk.Button(toolbar, text="➕ 添加", command=self.add_rule).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="✏️ 编辑", command=self.edit_rule).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="🗑️ 删除", command=self.delete_rule).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="🧹 清空", command=self.flush_rules).pack(side=tk.LEFT, padx=2)

        ttk.Separator(toolbar, orient=tk.VERTICAL).pack(side=tk.LEFT, padx=10, fill=tk.Y)

        self.mode_btn = ttk.Button(toolbar, text="", command=self.toggle_mode)
        self.mode_btn.pack(side=tk.LEFT, padx=2)

        ttk.Separator(toolbar, orient=tk.VERTICAL).pack(side=tk.LEFT, padx=10, fill=tk.Y)
        ttk.Button(toolbar, text="🔄 刷新", command=self.refresh_rules).pack(side=tk.LEFT, padx=2)

        self.count_label = ttk.Label(toolbar, text="规则数: 0")
        self.count_label.pack(side=tk.RIGHT, padx=10)

    def _build_table(self):
        main_frame = ttk.Frame(self.root)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        columns = ("ID", "协议", "源IP", "目的IP", "源端口", "目的端口", "时间", "接口", "动作")
        self.tree = ttk.Treeview(main_frame, columns=columns, show="headings", height=15)

        widths = {"ID": 40, "协议": 60, "源IP": 120, "目的IP": 120, "源端口": 60,
                  "目的端口": 60, "时间": 100, "接口": 80, "动作": 60}
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=widths.get(col, 80), anchor="center")

        scrollbar = ttk.Scrollbar(main_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda e: self.edit_rule())

    def _build_statusbar(self):
        self.status = ttk.Label(self.root, text="就绪", relief=tk.SUNKEN, anchor=tk.W)
        self.status.pack(side=tk.BOTTOM, fill=tk.X)

    def _update_mode_button(self, mode: str):
        if mode == "blacklist":
            self.mode_btn.config(text="🌙 黑名单 (默认允许)")
        else:
            self.mode_btn.config(text="☀️ 白名单 (默认拒绝)")

    def refresh_rules(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        success, rules = self.backend.list_rules()
        if not success:
            messagebox.showerror("获取规则失败", str(rules) if isinstance(rules, str) else "未知错误")
            return

        for rule in rules:
            values = (
                rule["id"],
                rule["protocol"],
                rule["src_ip"],
                rule["dst_ip"],
                rule["src_port"],
                rule["dst_port"],
                rule.get("time", "any"),
                rule.get("iface", "any"),
                rule["action"].upper(),
            )
            item = self.tree.insert("", tk.END, values=values)
            if rule["action"].upper() == "ACCEPT":
                self.tree.tag_configure("accept", background="#d4edda")
                self.tree.item(item, tags=("accept",))
            else:
                self.tree.tag_configure("drop", background="#f8d7da")
                self.tree.item(item, tags=("drop",))

        self.count_label.config(text=f"规则数: {len(rules)}")
        mode = self.backend.get_current_mode()
        self._update_mode_button(mode)
        self.status.config(text=f"当前模式: {mode}")

    def _on_select(self, event):
        sel = self.tree.selection()
        if sel:
            values = self.tree.item(sel[0], "values")
            self.selected_id = int(values[0]) if values else None
        else:
            self.selected_id = None

    def add_rule(self):
        dialog = RuleDialog(self.root, "添加规则")
        if dialog.result:
            success, msg = self.backend.add_rule(dialog.result)
            if success:
                messagebox.showinfo("成功", msg)
                self.refresh_rules()
            else:
                messagebox.showerror("添加失败", msg)

    def edit_rule(self):
        if self.selected_id is None:
            messagebox.showwarning("提示", "请先选中一条规则")
            return
        success, rules = self.backend.list_rules()
        if not success:
            messagebox.showerror("错误", "无法获取规则列表")
            return
        rule = next((r for r in rules if r["id"] == self.selected_id), None)
        if not rule:
            messagebox.showerror("错误", f"未找到规则 ID {self.selected_id}")
            return

        dialog = RuleDialog(self.root, "编辑规则", existing_rule=rule)
        if dialog.result:
            success, msg = self.backend.update_rule(self.selected_id, dialog.result)
            if success:
                messagebox.showinfo("成功", msg)
                self.refresh_rules()
            else:
                messagebox.showerror("更新失败", msg)

    def delete_rule(self):
        if self.selected_id is None:
            messagebox.showwarning("提示", "请先选中一条规则")
            return
        if not messagebox.askyesno("确认删除", f"确定要删除规则 ID {self.selected_id} 吗？"):
            return
        success, msg = self.backend.delete_rule(self.selected_id)
        if success:
            messagebox.showinfo("成功", msg)
            self.refresh_rules()
        else:
            messagebox.showerror("删除失败", msg)

    def flush_rules(self):
        if not messagebox.askyesno("确认清空", "确定要清空所有规则吗？"):
            return
        success, msg = self.backend.flush_rules()
        if success:
            messagebox.showinfo("成功", msg)
            self.refresh_rules()
        else:
            messagebox.showerror("清空失败", msg)

    def set_mode(self, mode: str):
        success, msg = self.backend.set_mode(mode)
        if success:
            messagebox.showinfo("成功", msg)
            self.refresh_rules()
        else:
            messagebox.showerror("切换失败", msg)

    def toggle_mode(self):
        current = self.backend.get_current_mode()
        new_mode = "whitelist" if current == "blacklist" else "blacklist"
        self.set_mode(new_mode)

    def import_rules(self):
        filepath = filedialog.askopenfilename(
            title="选择规则文件",
            filetypes=[("JSON/CSV files", "*.json *.csv"), ("All files", "*.*")]
        )
        if not filepath:
            return

        try:
            rules = []
            if filepath.endswith('.json'):
                with open(filepath, 'r') as f:
                    data = json.load(f)
                    rules = data if isinstance(data, list) else [data]
            else:
                with open(filepath, 'r', newline='') as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        rule = {}
                        for k, v in row.items():
                            k2 = k.lower()
                            if k2 in ("protocol", "src_ip", "dst_ip", "action", "iface"):
                                rule[k2] = v
                            elif k2 in ("src_port", "dst_port", "icmp_type", "icmp_code"):
                                rule[k2] = int(v) if v else 0
                        rules.append(rule)

            count, errors = 0, []
            for idx, r in enumerate(rules, 1):
                params = {
                    "protocol": r.get("protocol", "any"),
                    "src_ip": r.get("src_ip", "0.0.0.0"),
                    "dst_ip": r.get("dst_ip", "0.0.0.0"),
                    "src_port": r.get("src_port", 0),
                    "dst_port": r.get("dst_port", 0),
                    "action": r.get("action", "drop"),
                    "iface": r.get("iface", ""),
                    "icmp_type": r.get("icmp_type", 0),
                    "icmp_code": r.get("icmp_code", 0),
                }
                if "start_time" in r and "end_time" in r:
                    params["start_time"] = r["start_time"]
                    params["end_time"] = r["end_time"]
                success, msg = self.backend.add_rule(params)
                if success:
                    count += 1
                else:
                    errors.append(f"第{idx}条: {msg}")

            if errors:
                messagebox.showwarning("部分导入失败", f"成功 {count} 条，失败:\n" + "\n".join(errors[:10]))
            else:
                messagebox.showinfo("导入成功", f"成功导入 {count} 条规则")
            self.refresh_rules()
        except Exception as e:
            messagebox.showerror("导入错误", str(e))

    def export_rules(self):
        filepath = filedialog.asksaveasfilename(
            title="保存规则文件",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("CSV", "*.csv")]
        )
        if not filepath:
            return
        success, rules = self.backend.list_rules()
        if not success:
            messagebox.showerror("错误", "无法获取规则列表")
            return
        try:
            if filepath.endswith('.json'):
                with open(filepath, 'w') as f:
                    json.dump(rules, f, indent=2)
            else:
                with open(filepath, 'w', newline='') as f:
                    if rules:
                        writer = csv.DictWriter(f, fieldnames=list(rules[0].keys()))
                        writer.writeheader()
                        writer.writerows(rules)
            messagebox.showinfo("导出成功", f"已导出 {len(rules)} 条规则")
        except Exception as e:
            messagebox.showerror("导出失败", str(e))


if __name__ == "__main__":
    root = tk.Tk()
    app = FirewallGUI(root)
    root.mainloop()