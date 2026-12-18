"""Sentinel IDS - desktop application.

Start the app with::

    python main.py                # opens the window
    python main.py path/to/log.csv  # opens the window and loads a log

The detection logic lives in ids.py; this file is only the user interface
(built with tkinter, which ships with Python, so there is nothing to install).
"""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from dataclasses import asdict
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
from typing import Callable

import ids

APP_NAME = "Sentinel IDS"

# --------------------------------------------------------------------------- #
# Look and feel
# --------------------------------------------------------------------------- #

COLORS = {
    "bg": "#0e131a",
    "sidebar": "#111821",
    "panel": "#151d27",
    "card": "#1a2430",
    "card_hover": "#212d3b",
    "border": "#263241",
    "text": "#e6edf3",
    "muted": "#8a97a8",
    "faint": "#5b6878",
    "accent": "#2fbfa5",
    "accent_dim": "#1d6f62",
    "accent_text": "#06231d",
    "row_alt": "#17202b",
    "select": "#24405a",
    "danger": "#e5484d",
    "timeline": "#3b5d80",
}
SEVERITY_COLORS = {
    "Critical": "#ff4d5a",
    "High": "#ff8a3d",
    "Medium": "#f2c14e",
    "Low": "#58a6ff",
}

if sys.platform.startswith("win"):
    UI_FONT, MONO_FONT = "Segoe UI", "Consolas"
elif sys.platform == "darwin":
    UI_FONT, MONO_FONT = "Helvetica Neue", "Menlo"
else:
    UI_FONT, MONO_FONT = "DejaVu Sans", "DejaVu Sans Mono"


def font(size: int = 10, weight: str = "normal") -> tuple:
    return (UI_FONT, size, weight)


def resource_path(*parts: str) -> str:
    """Locate bundled files both from source and inside a PyInstaller build."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, *parts)


def fmt_time(ts: datetime | None) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


# --------------------------------------------------------------------------- #
# Small reusable widgets
# --------------------------------------------------------------------------- #


class FlatButton(tk.Label):
    """A label that behaves like a button so it looks the same on every OS."""

    def __init__(
        self,
        master,
        text: str,
        command: Callable[[], None],
        kind: str = "secondary",
        **kw,
    ):
        palette = {
            "primary": (COLORS["accent"], COLORS["accent_text"], "#45d6bb"),
            "secondary": (COLORS["card"], COLORS["text"], COLORS["card_hover"]),
            "ghost": (COLORS["panel"], COLORS["muted"], COLORS["card"]),
        }[kind]
        self._bg, self._fg, self._hover = palette
        super().__init__(
            master,
            text=text,
            bg=self._bg,
            fg=self._fg,
            font=font(10, "bold" if kind == "primary" else "normal"),
            padx=14,
            pady=7,
            cursor="hand2",
            highlightthickness=1 if kind == "secondary" else 0,
            highlightbackground=COLORS["border"],
            **kw,
        )
        self._command = command
        self._enabled = True
        self.bind("<Enter>", lambda e: self._enabled and self.config(bg=self._hover))
        self.bind("<Leave>", lambda e: self.config(bg=self._bg))
        self.bind("<Button-1>", lambda e: self.invoke())
        self.configure(takefocus=1)
        self.bind("<Return>", lambda e: self.invoke())
        self.bind("<space>", lambda e: self.invoke())

    def invoke(self) -> None:
        if self._enabled:
            self._command()

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self.config(fg=self._fg if enabled else COLORS["faint"], cursor="hand2" if enabled else "arrow")


class NavButton(tk.Frame):
    """Sidebar navigation entry with an active indicator bar."""

    def __init__(self, master, icon: str, text: str, command: Callable[[], None]):
        super().__init__(master, bg=COLORS["sidebar"], cursor="hand2")
        self._command = command
        self.indicator = tk.Frame(self, width=3, bg=COLORS["sidebar"])
        self.indicator.pack(side="left", fill="y")
        self.icon = tk.Label(self, text=icon, width=2, bg=COLORS["sidebar"], fg=COLORS["muted"], font=font(12))
        self.icon.pack(side="left", padx=(14, 6), pady=9)
        self.label = tk.Label(self, text=text, anchor="w", bg=COLORS["sidebar"], fg=COLORS["muted"], font=font(10))
        self.label.pack(side="left", fill="x", expand=True)
        self.badge = tk.Label(self, text="", bg=COLORS["sidebar"], fg=COLORS["text"], font=font(8, "bold"), padx=6)
        self.badge.pack(side="right", padx=12)
        self.active = False
        for widget in (self, self.icon, self.label, self.badge):
            widget.bind("<Button-1>", lambda e: self._command())
            widget.bind("<Enter>", lambda e: self._hover(True))
            widget.bind("<Leave>", lambda e: self._hover(False))

    def _paint(self, bg: str) -> None:
        for widget in (self, self.icon, self.label):
            widget.config(bg=bg)
        if not self.badge.cget("text"):
            self.badge.config(bg=bg)

    def _hover(self, inside: bool) -> None:
        if not self.active:
            self._paint(COLORS["panel"] if inside else COLORS["sidebar"])

    def set_active(self, active: bool) -> None:
        self.active = active
        self._paint(COLORS["panel"] if active else COLORS["sidebar"])
        self.indicator.config(bg=COLORS["accent"] if active else COLORS["sidebar"])
        fg = COLORS["text"] if active else COLORS["muted"]
        self.icon.config(fg=COLORS["accent"] if active else COLORS["muted"])
        self.label.config(fg=fg, font=font(10, "bold" if active else "normal"))

    def set_badge(self, text: str, color: str | None = None) -> None:
        if text:
            self.badge.config(text=text, bg=color or COLORS["card"])
        else:
            self.badge.config(text="", bg=self.label.cget("bg"))


class StatCard(tk.Frame):
    def __init__(self, master, title: str, accent: str):
        super().__init__(master, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
        tk.Frame(self, bg=accent, height=3).pack(fill="x")
        body = tk.Frame(self, bg=COLORS["card"])
        body.pack(fill="both", expand=True, padx=16, pady=(10, 14))
        tk.Label(body, text=title.upper(), bg=COLORS["card"], fg=COLORS["muted"], font=font(8, "bold")).pack(anchor="w")
        self.value = tk.Label(body, text="-", bg=COLORS["card"], fg=COLORS["text"], font=font(24, "bold"))
        self.value.pack(anchor="w", pady=(2, 0))
        self.detail = tk.Label(body, text="", bg=COLORS["card"], fg=COLORS["faint"], font=font(9), anchor="w")
        self.detail.pack(anchor="w", fill="x")

    def set(self, value: str, detail: str = "") -> None:
        self.value.config(text=value)
        self.detail.config(text=detail)


class Panel(tk.Frame):
    """A bordered card with a heading."""

    def __init__(self, master, title: str, subtitle: str = ""):
        super().__init__(master, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
        head = tk.Frame(self, bg=COLORS["card"])
        head.pack(fill="x", padx=16, pady=(12, 4))
        tk.Label(head, text=title, bg=COLORS["card"], fg=COLORS["text"], font=font(11, "bold")).pack(side="left")
        self.subtitle = tk.Label(head, text=subtitle, bg=COLORS["card"], fg=COLORS["faint"], font=font(9))
        self.subtitle.pack(side="left", padx=10)
        self.actions = tk.Frame(head, bg=COLORS["card"])
        self.actions.pack(side="right")
        self.body = tk.Frame(self, bg=COLORS["card"])
        self.body.pack(fill="both", expand=True, padx=16, pady=(4, 14))


# --------------------------------------------------------------------------- #
# Charts (drawn on a Canvas, so no plotting library is needed)
# --------------------------------------------------------------------------- #


class SeverityChart(tk.Canvas):
    def __init__(self, master, height: int = 170):
        super().__init__(master, height=height, bg=COLORS["card"], highlightthickness=0)
        self.counts: dict[str, int] = {}
        self.bind("<Configure>", lambda e: self.redraw())

    def set_data(self, counts: dict[str, int]) -> None:
        self.counts = counts
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 20:
            return
        labels = list(SEVERITY_COLORS)
        peak = max([self.counts.get(k, 0) for k in labels] + [1])
        row_h = h / len(labels)
        label_w, num_w = 74, 36
        for i, label in enumerate(labels):
            count = self.counts.get(label, 0)
            y = i * row_h + row_h / 2
            self.create_text(0, y, text=label, anchor="w", fill=COLORS["muted"], font=font(10))
            x0, x1 = label_w, w - num_w
            self.create_rectangle(x0, y - 7, x1, y + 7, fill=COLORS["panel"], outline="")
            if count:
                bar_end = x0 + max((x1 - x0) * count / peak, 6)
                self.create_rectangle(x0, y - 7, bar_end, y + 7, fill=SEVERITY_COLORS[label], outline="")
            self.create_text(w - 2, y, text=str(count), anchor="e", fill=COLORS["text"], font=font(11, "bold"))


class TimelineChart(tk.Canvas):
    def __init__(self, master, height: int = 170):
        super().__init__(master, height=height, bg=COLORS["card"], highlightthickness=0)
        self.buckets: list[tuple[datetime, int, int]] = []
        self.alerts: list[ids.Alert] = []
        self.bind("<Configure>", lambda e: self.redraw())

    def set_data(self, buckets, alerts) -> None:
        self.buckets = buckets
        self.alerts = alerts
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 40:
            return
        top, bottom, left = 16, 22, 34
        plot_h = h - top - bottom
        if not self.buckets:
            self.create_text(w / 2, h / 2, text="No events loaded", fill=COLORS["faint"], font=font(10))
            return
        peak = max(t for _, t, _ in self.buckets) or 1
        n = len(self.buckets)
        slot = (w - left) / n
        gap = max(1, slot * 0.18)
        # gridlines
        for frac in (0.5, 1.0):
            y = top + plot_h * (1 - frac)
            self.create_line(left, y, w, y, fill=COLORS["border"], dash=(2, 4))
            self.create_text(left - 6, y, text=str(round(peak * frac)), anchor="e", fill=COLORS["faint"], font=font(8))
        self.create_line(left, top + plot_h, w, top + plot_h, fill=COLORS["border"])
        for i, (_, total, bad) in enumerate(self.buckets):
            x0 = left + i * slot + gap / 2
            x1 = left + (i + 1) * slot - gap / 2
            th = plot_h * total / peak
            bh = plot_h * bad / peak
            if total:
                self.create_rectangle(x0, top + plot_h - th, x1, top + plot_h, fill=COLORS["timeline"], outline="")
            if bad:
                self.create_rectangle(x0, top + plot_h - bh, x1, top + plot_h, fill=COLORS["danger"], outline="")
        # alert markers
        start = self.buckets[0][0]
        end = self.buckets[-1][0] + (self.buckets[-1][0] - start) / max(n - 1, 1)
        span = max((end - start).total_seconds(), 1)
        for alert in self.alerts:
            frac = (alert.timestamp - start).total_seconds() / span
            x = left + min(max(frac, 0), 1) * (w - left)
            color = SEVERITY_COLORS[alert.severity.label]
            self.create_polygon(x - 5, 2, x + 5, 2, x, 10, fill=color, outline="")
        # x labels
        self.create_text(left, h - 4, text=start.strftime("%H:%M"), anchor="sw", fill=COLORS["faint"], font=font(8))
        self.create_text(w, h - 4, text=end.strftime("%H:%M"), anchor="se", fill=COLORS["faint"], font=font(8))
        mid = start + (end - start) / 2
        self.create_text(left + (w - left) / 2, h - 4, text=mid.strftime("%H:%M"), anchor="s", fill=COLORS["faint"], font=font(8))


# --------------------------------------------------------------------------- #
# Table helper
# --------------------------------------------------------------------------- #


def make_table(master, columns: list[tuple[str, str, int]], height: int = 10) -> ttk.Treeview:
    """columns: (key, heading, width). Returns a Treeview with scrollbar and sorting."""
    frame = tk.Frame(master, bg=COLORS["card"])
    frame.pack(fill="both", expand=True)
    tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", height=height, selectmode="browse")
    vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=vsb.set)
    tree.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    for key, heading, width in columns:
        tree.heading(key, text=heading, anchor="w", command=lambda k=key: sort_tree(tree, k))
        tree.column(key, width=width, minwidth=40, anchor="w", stretch=key == columns[-1][0] or width > 200)
    tree.tag_configure("odd", background=COLORS["row_alt"])
    for label, color in SEVERITY_COLORS.items():
        tree.tag_configure(label, foreground=color)
    return tree


SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def sort_tree(tree: ttk.Treeview, column: str) -> None:
    descending = getattr(tree, "_sort", None) == (column, False)
    rows = [(tree.set(item, column), item) for item in tree.get_children("")]

    def key(value: str):
        if value in SEVERITY_ORDER:
            return (0, SEVERITY_ORDER[value], "")
        try:
            return (0, float(value.replace(",", "")), "")
        except ValueError:
            return (1, 0, value.lower())

    rows.sort(key=lambda r: key(r[0]), reverse=descending)
    for index, (_, item) in enumerate(rows):
        tree.move(item, "", index)
        tags = [t for t in tree.item(item, "tags") if t != "odd"]
        if index % 2:
            tags.append("odd")
        tree.item(item, tags=tags)
    tree._sort = (column, descending)  # type: ignore[attr-defined]


# --------------------------------------------------------------------------- #
# Pages
# --------------------------------------------------------------------------- #


class Page(tk.Frame):
    title = ""
    subtitle = ""

    def __init__(self, master, app: "SentinelApp"):
        super().__init__(master, bg=COLORS["bg"])
        self.app = app
        head = tk.Frame(self, bg=COLORS["bg"])
        head.pack(fill="x", padx=28, pady=(22, 12))
        tk.Label(head, text=self.title, bg=COLORS["bg"], fg=COLORS["text"], font=font(18, "bold")).pack(anchor="w")
        self.subtitle_label = tk.Label(head, text=self.subtitle, bg=COLORS["bg"], fg=COLORS["muted"], font=font(10))
        self.subtitle_label.pack(anchor="w", pady=(2, 0))
        self.header_actions = tk.Frame(head, bg=COLORS["bg"])
        self.header_actions.place(relx=1.0, rely=0.5, anchor="e")
        self.content = tk.Frame(self, bg=COLORS["bg"])
        self.content.pack(fill="both", expand=True, padx=28, pady=(0, 22))

    def refresh(self) -> None:  # called when results change
        pass


class EmptyState(tk.Frame):
    def __init__(self, master, app: "SentinelApp", message: str):
        super().__init__(master, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
        inner = tk.Frame(self, bg=COLORS["card"])
        inner.place(relx=0.5, rely=0.45, anchor="center")
        tk.Label(inner, text="\u25c8", bg=COLORS["card"], fg=COLORS["accent"], font=font(34)).pack()
        tk.Label(inner, text="No log loaded yet", bg=COLORS["card"], fg=COLORS["text"], font=font(14, "bold")).pack(pady=(6, 4))
        tk.Label(inner, text=message, bg=COLORS["card"], fg=COLORS["muted"], font=font(10), justify="center").pack()
        row = tk.Frame(inner, bg=COLORS["card"])
        row.pack(pady=16)
        FlatButton(row, "Import log file\u2026", app.choose_file, kind="primary").pack(side="left", padx=4)
        FlatButton(row, "Try the sample attack log", app.load_sample).pack(side="left", padx=4)


class DashboardPage(Page):
    title = "Dashboard"
    subtitle = "Overview of the loaded log and everything the detection engine found."

    def __init__(self, master, app):
        super().__init__(master, app)
        self.empty = EmptyState(
            self.content, app, "Import a CSV network log to see event totals,\nalert counts and findings here."
        )
        self.main = tk.Frame(self.content, bg=COLORS["bg"])

        cards = tk.Frame(self.main, bg=COLORS["bg"])
        cards.pack(fill="x")
        self.card_events = StatCard(cards, "Total events", COLORS["accent"])
        self.card_alerts = StatCard(cards, "Alerts", SEVERITY_COLORS["High"])
        self.card_severe = StatCard(cards, "Critical + high", SEVERITY_COLORS["Critical"])
        self.card_sources = StatCard(cards, "Source IPs", SEVERITY_COLORS["Low"])
        for i, card in enumerate((self.card_events, self.card_alerts, self.card_severe, self.card_sources)):
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 12, 0))
            cards.columnconfigure(i, weight=1, uniform="cards")

        charts = tk.Frame(self.main, bg=COLORS["bg"])
        charts.pack(fill="x", pady=14)
        sev = Panel(charts, "Alerts by severity")
        sev.grid(row=0, column=0, sticky="nsew")
        self.severity_chart = SeverityChart(sev.body, height=150)
        self.severity_chart.pack(fill="both", expand=True)
        tl = Panel(charts, "Event timeline", "red = failed logins / denied connections \u00b7 \u25bc = alert")
        tl.grid(row=0, column=1, sticky="nsew", padx=(14, 0))
        self.timeline_chart = TimelineChart(tl.body, height=150)
        self.timeline_chart.pack(fill="both", expand=True)
        charts.columnconfigure(0, weight=2, uniform="charts")
        charts.columnconfigure(1, weight=5, uniform="charts")

        findings = Panel(self.main, "Findings", "double-click a row for details")
        findings.pack(fill="both", expand=True)
        FlatButton(findings.actions, "Export report\u2026", app.export_html, kind="ghost").pack(side="right")
        self.table = make_table(
            findings.body,
            [
                ("severity", "Severity", 90),
                ("time", "Time", 165),
                ("source", "Source IP", 130),
                ("rule", "Rule", 205),
                ("events", "Events", 70),
                ("title", "Finding", 320),
            ],
            height=8,
        )
        self.table.bind("<Double-1>", self._open_alert)
        self.table.bind("<Return>", self._open_alert)
        self.no_findings = tk.Label(
            findings.body,
            text="\u2713  No suspicious activity detected with the current thresholds.",
            bg=COLORS["card"],
            fg=COLORS["accent"],
            font=font(10),
        )
        self.refresh()

    def _open_alert(self, _event=None) -> None:
        selected = self.table.selection()
        if selected:
            self.app.show_alert(selected[0])

    def refresh(self) -> None:
        result = self.app.result
        if result is None:
            self.main.pack_forget()
            self.empty.pack(fill="both", expand=True)
            return
        self.empty.pack_forget()
        self.main.pack(fill="both", expand=True)
        s = result.summary
        skipped = f"{s.invalid_rows} invalid row(s) skipped" if s.invalid_rows else "all rows valid"
        self.card_events.set(f"{s.total_events:,}", skipped)
        rules = len(s.alerts_by_rule)
        self.card_alerts.set(str(s.alert_count), f"from {rules} rule{'s' if rules != 1 else ''}" if rules else "nothing triggered")
        severe = s.alerts_by_severity.get("Critical", 0) + s.alerts_by_severity.get("High", 0)
        self.card_severe.set(
            str(severe),
            f"{s.alerts_by_severity.get('Critical', 0)} critical, {s.alerts_by_severity.get('High', 0)} high",
        )
        flagged = len({a.source_ip for a in result.alerts})
        self.card_sources.set(str(s.unique_sources), f"{flagged} flagged \u00b7 {s.unique_destinations} destinations")
        self.severity_chart.set_data(s.alerts_by_severity)
        self.timeline_chart.set_data(ids.events_per_bucket(result.parse.events, 48), result.alerts)

        self.table.delete(*self.table.get_children())
        ordered = sorted(result.alerts, key=lambda a: (-a.severity, a.timestamp))
        for i, alert in enumerate(ordered):
            tags = [alert.severity.label] + (["odd"] if i % 2 else [])
            self.table.insert(
                "",
                "end",
                iid=alert.alert_id,
                values=(alert.severity.label, fmt_time(alert.timestamp), alert.source_ip, alert.rule, alert.event_count, alert.title),
                tags=tags,
            )
        if result.alerts:
            self.no_findings.place_forget()
        else:
            self.no_findings.place(relx=0.5, rely=0.55, anchor="center")


class AlertsPage(Page):
    title = "Alerts"
    subtitle = "Every finding with its evidence and recommended response."

    def __init__(self, master, app):
        super().__init__(master, app)
        FlatButton(self.header_actions, "Export CSV", app.export_csv).pack(side="left", padx=4)
        FlatButton(self.header_actions, "Export JSON", app.export_json).pack(side="left", padx=4)
        FlatButton(self.header_actions, "Export HTML report", app.export_html, kind="primary").pack(side="left", padx=(4, 0))

        self.empty = EmptyState(self.content, app, "Alerts appear here after a log has been analysed.")
        self.main = tk.Frame(self.content, bg=COLORS["bg"])

        filters = tk.Frame(self.main, bg=COLORS["bg"])
        filters.pack(fill="x", pady=(0, 10))
        tk.Label(filters, text="Severity", bg=COLORS["bg"], fg=COLORS["muted"], font=font(9)).pack(side="left")
        self.severity_var = tk.StringVar(value="All")
        sev = ttk.Combobox(filters, textvariable=self.severity_var, state="readonly", width=10,
                           values=["All", "Critical", "High", "Medium", "Low"])
        sev.pack(side="left", padx=(6, 16))
        sev.bind("<<ComboboxSelected>>", lambda e: self.populate())
        tk.Label(filters, text="Rule", bg=COLORS["bg"], fg=COLORS["muted"], font=font(9)).pack(side="left")
        self.rule_var = tk.StringVar(value="All")
        rule = ttk.Combobox(filters, textvariable=self.rule_var, state="readonly", width=26,
                            values=["All", ids.RULE_FAILED_LOGINS, ids.RULE_PORT_SCAN, ids.RULE_VOLUME])
        rule.pack(side="left", padx=(6, 16))
        rule.bind("<<ComboboxSelected>>", lambda e: self.populate())
        tk.Label(filters, text="Search", bg=COLORS["bg"], fg=COLORS["muted"], font=font(9)).pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *a: self.populate())
        ttk.Entry(filters, textvariable=self.search_var, width=24).pack(side="left", padx=6)
        self.count_label = tk.Label(filters, text="", bg=COLORS["bg"], fg=COLORS["faint"], font=font(9))
        self.count_label.pack(side="right")

        split = tk.PanedWindow(self.main, orient="vertical", bg=COLORS["bg"], sashwidth=8, bd=0)
        split.pack(fill="both", expand=True)
        table_panel = Panel(split, "Findings")
        self.table = make_table(
            table_panel.body,
            [
                ("id", "ID", 96),
                ("severity", "Severity", 84),
                ("time", "First seen", 165),
                ("source", "Source IP", 130),
                ("rule", "Rule", 205),
                ("events", "Events", 64),
                ("title", "Finding", 300),
            ],
            height=6,
        )
        self.table.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
        detail_panel = Panel(split, "Details")
        self.detail = tk.Text(
            detail_panel.body,
            bg=COLORS["card"],
            fg=COLORS["text"],
            relief="flat",
            wrap="word",
            font=font(10),
            height=12,
            padx=2,
            pady=2,
            highlightthickness=0,
            insertbackground=COLORS["text"],
        )
        detail_scroll = ttk.Scrollbar(detail_panel.body, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=detail_scroll.set)
        detail_scroll.pack(side="right", fill="y")
        self.detail.pack(side="left", fill="both", expand=True)
        self.detail.tag_configure("h", font=font(13, "bold"), spacing3=6)
        self.detail.tag_configure("label", foreground=COLORS["muted"], font=font(9, "bold"), spacing1=10, spacing3=3)
        self.detail.tag_configure("mono", font=(MONO_FONT, 10))
        self.detail.tag_configure("bullet", lmargin1=8, lmargin2=22, spacing3=2)
        self.detail.tag_configure("resp", lmargin1=8, lmargin2=8, foreground=COLORS["accent"])
        for label, color in SEVERITY_COLORS.items():
            self.detail.tag_configure(label, foreground=color, font=font(10, "bold"))
        self.detail.config(state="disabled")
        split.add(table_panel, minsize=150, height=250, stretch="always")
        split.add(detail_panel, minsize=160, stretch="always")
        self.refresh()

    def refresh(self) -> None:
        if self.app.result is None:
            self.main.pack_forget()
            self.empty.pack(fill="both", expand=True)
            return
        self.empty.pack_forget()
        self.main.pack(fill="both", expand=True)
        self.populate()

    def populate(self) -> None:
        result = self.app.result
        if result is None:
            return
        previous = self.table.selection()
        self.table.delete(*self.table.get_children())
        sev, rule, needle = self.severity_var.get(), self.rule_var.get(), self.search_var.get().strip().lower()
        shown = 0
        for alert in result.alerts:
            if sev != "All" and alert.severity.label != sev:
                continue
            if rule != "All" and alert.rule != rule:
                continue
            haystack = " ".join([alert.title, alert.source_ip, alert.rule, *alert.evidence, *alert.targets]).lower()
            if needle and needle not in haystack:
                continue
            tags = [alert.severity.label] + (["odd"] if shown % 2 else [])
            self.table.insert(
                "",
                "end",
                iid=alert.alert_id,
                values=(alert.alert_id, alert.severity.label, fmt_time(alert.timestamp), alert.source_ip,
                        alert.rule, alert.event_count, alert.title),
                tags=tags,
            )
            shown += 1
        self.count_label.config(text=f"{shown} of {len(result.alerts)} alerts")
        keep = [p for p in previous if self.table.exists(p)]
        if keep:
            self.table.selection_set(keep[0])
        elif self.table.get_children():
            self.table.selection_set(self.table.get_children()[0])
        else:
            self.show_detail()

    def select(self, alert_id: str) -> None:
        self.severity_var.set("All")
        self.rule_var.set("All")
        self.search_var.set("")
        self.populate()
        if self.table.exists(alert_id):
            self.table.selection_set(alert_id)
            self.table.see(alert_id)

    def show_detail(self) -> None:
        result = self.app.result
        self.detail.config(state="normal")
        self.detail.delete("1.0", "end")
        selected = self.table.selection()
        alert = None
        if result and selected:
            alert = next((a for a in result.alerts if a.alert_id == selected[0]), None)
        if alert is None:
            msg = "No alerts match the current filters." if result and result.alerts else "No alerts to show."
            self.detail.insert("end", msg)
        else:
            self.detail.insert("end", alert.title + "\n", "h")
            self.detail.insert("end", f"\u25cf {alert.severity.label}", alert.severity.label)
            self.detail.insert("end", f"   {alert.alert_id}   \u00b7   {alert.rule}   \u00b7   source ")
            self.detail.insert("end", alert.source_ip, "mono")
            self.detail.insert("end", f"\nFirst seen {fmt_time(alert.first_seen)}   \u00b7   last seen {fmt_time(alert.last_seen)}   \u00b7   {alert.event_count} events\n")
            self.detail.insert("end", "EVIDENCE\n", "label")
            for item in alert.evidence:
                self.detail.insert("end", f"\u2022  {item}\n", "bullet")
            self.detail.insert("end", "RECOMMENDED RESPONSE\n", "label")
            self.detail.insert("end", alert.recommended_response + "\n", "resp")
        self.detail.config(state="disabled")


class EventsPage(Page):
    title = "Events"
    subtitle = "Every parsed log entry, plus any rows that were skipped as invalid."
    MAX_ROWS = 5000

    def __init__(self, master, app):
        super().__init__(master, app)
        self.empty = EmptyState(self.content, app, "Parsed log entries appear here.")
        self.main = tk.Frame(self.content, bg=COLORS["bg"])

        filters = tk.Frame(self.main, bg=COLORS["bg"])
        filters.pack(fill="x", pady=(0, 10))
        tk.Label(filters, text="Event type", bg=COLORS["bg"], fg=COLORS["muted"], font=font(9)).pack(side="left")
        self.type_var = tk.StringVar(value="All")
        box = ttk.Combobox(filters, textvariable=self.type_var, state="readonly", width=18, values=["All", *ids.EVENT_TYPES])
        box.pack(side="left", padx=(6, 16))
        box.bind("<<ComboboxSelected>>", lambda e: self.populate())
        tk.Label(filters, text="IP / user / port", bg=COLORS["bg"], fg=COLORS["muted"], font=font(9)).pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *a: self._schedule())
        ttk.Entry(filters, textvariable=self.search_var, width=24).pack(side="left", padx=6)
        self.count_label = tk.Label(filters, text="", bg=COLORS["bg"], fg=COLORS["faint"], font=font(9))
        self.count_label.pack(side="right")

        self.notebook = ttk.Notebook(self.main)
        self.notebook.pack(fill="both", expand=True)
        events_tab = tk.Frame(self.notebook, bg=COLORS["card"])
        self.notebook.add(events_tab, text="  Events  ")
        inner = tk.Frame(events_tab, bg=COLORS["card"])
        inner.pack(fill="both", expand=True, padx=12, pady=12)
        self.table = make_table(
            inner,
            [
                ("line", "Line", 60),
                ("time", "Timestamp", 165),
                ("type", "Event type", 140),
                ("src", "Source IP", 130),
                ("dst", "Destination", 130),
                ("port", "Port", 60),
                ("proto", "Proto", 60),
                ("user", "User", 100),
                ("bytes", "Bytes", 100),
            ],
            height=16,
        )
        self.table.tag_configure("login_failure", foreground=SEVERITY_COLORS["High"])
        self.table.tag_configure("connection_denied", foreground=SEVERITY_COLORS["Medium"])
        errors_tab = tk.Frame(self.notebook, bg=COLORS["card"])
        self.notebook.add(errors_tab, text="  Skipped rows  ")
        inner = tk.Frame(errors_tab, bg=COLORS["card"])
        inner.pack(fill="both", expand=True, padx=12, pady=12)
        self.errors = make_table(inner, [("line", "Line", 70), ("problem", "Problem", 700)], height=16)
        self._pending = None
        self.refresh()

    def _schedule(self) -> None:
        if self._pending:
            self.after_cancel(self._pending)
        self._pending = self.after(200, self.populate)

    def refresh(self) -> None:
        result = self.app.result
        if result is None:
            self.main.pack_forget()
            self.empty.pack(fill="both", expand=True)
            return
        self.empty.pack_forget()
        self.main.pack(fill="both", expand=True)
        self.errors.delete(*self.errors.get_children())
        for i, issue in enumerate(result.parse.errors):
            self.errors.insert("", "end", values=(issue.line_number, issue.message), tags=["odd"] if i % 2 else [])
        if result.parse.error_count > len(result.parse.errors):
            self.errors.insert("", "end", values=("", f"... and {result.parse.error_count - len(result.parse.errors)} more"))
        self.notebook.tab(1, text=f"  Skipped rows ({result.parse.error_count})  ")
        self.populate()

    def populate(self) -> None:
        self._pending = None
        result = self.app.result
        if result is None:
            return
        self.table.delete(*self.table.get_children())
        etype, needle = self.type_var.get(), self.search_var.get().strip().lower()
        matched = 0
        for e in result.parse.events:
            if etype != "All" and e.event_type != etype:
                continue
            if needle and needle not in f"{e.src_ip} {e.dst_ip} {e.dst_port} {e.username or ''}".lower():
                continue
            matched += 1
            if matched > self.MAX_ROWS:
                continue
            tags = [e.event_type] + (["odd"] if matched % 2 == 0 else [])
            self.table.insert(
                "",
                "end",
                values=(e.line_number, fmt_time(e.timestamp), e.event_type, e.src_ip, e.dst_ip, e.dst_port,
                        e.protocol, e.username or "", f"{e.bytes:,}" if e.bytes is not None else ""),
                tags=tags,
            )
        note = f" (showing first {self.MAX_ROWS:,})" if matched > self.MAX_ROWS else ""
        self.count_label.config(text=f"{matched:,} of {len(result.parse.events):,} events{note}")


class ImportPage(Page):
    title = "Import log"
    subtitle = "Load a CSV network log. Every row is validated before detection runs."

    def __init__(self, master, app):
        super().__init__(master, app)
        drop = tk.Frame(self.content, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["accent_dim"])
        drop.pack(fill="x")
        inner = tk.Frame(drop, bg=COLORS["card"])
        inner.pack(pady=26)
        tk.Label(inner, text="\u2b06", bg=COLORS["card"], fg=COLORS["accent"], font=font(26)).pack()
        tk.Label(inner, text="Choose a CSV log to analyse", bg=COLORS["card"], fg=COLORS["text"], font=font(13, "bold")).pack(pady=(4, 2))
        tk.Label(inner, text="Firewall, VPN or authentication exports work once they have the columns below.",
                 bg=COLORS["card"], fg=COLORS["muted"], font=font(10)).pack()
        row = tk.Frame(inner, bg=COLORS["card"])
        row.pack(pady=(14, 0))
        FlatButton(row, "Choose file\u2026", app.choose_file, kind="primary").pack(side="left", padx=4)
        FlatButton(row, "Load sample attack log", app.load_sample).pack(side="left", padx=4)
        FlatButton(row, "Load sample normal log", lambda: app.load_sample("sample_normal.csv")).pack(side="left", padx=4)

        lower = tk.Frame(self.content, bg=COLORS["bg"])
        lower.pack(fill="both", expand=True, pady=(14, 0))
        fmt = Panel(lower, "Expected format")
        fmt.grid(row=0, column=0, sticky="nsew")
        text = (
            "Required columns:\n"
            "  timestamp, src_ip, dst_ip, dst_port,\n"
            "  protocol, event_type\n\n"
            "Optional columns:\n"
            "  src_port, username, bytes\n\n"
            "event_type values:\n"
            "  login_success, login_failure,\n"
            "  connection, connection_denied\n\n"
            "Timestamps: 2026-10-15 09:23:04, ISO 8601\n"
            "  (2026-10-15T09:23:04Z) or Unix epoch seconds\n\n"
            "Example row:\n"
            "  2026-10-15 09:23:04,203.0.113.45,10.0.0.5,\n"
            "  22,TCP,login_failure,admin"
        )
        tk.Label(fmt.body, text=text, justify="left", anchor="nw", bg=COLORS["card"], fg=COLORS["muted"],
                 font=(MONO_FONT, 9)).pack(fill="both", expand=True)
        status = Panel(lower, "Last import")
        status.grid(row=0, column=1, sticky="nsew", padx=(14, 0))
        self.status = tk.Text(status.body, bg=COLORS["card"], fg=COLORS["text"], relief="flat", wrap="word",
                              font=font(10), height=12, highlightthickness=0)
        self.status.pack(fill="both", expand=True)
        self.status.tag_configure("ok", foreground=COLORS["accent"], font=font(10, "bold"))
        self.status.tag_configure("bad", foreground=SEVERITY_COLORS["Critical"], font=font(10, "bold"))
        self.status.tag_configure("muted", foreground=COLORS["muted"])
        self.status.tag_configure("mono", font=(MONO_FONT, 9), foreground=SEVERITY_COLORS["Medium"])
        lower.columnconfigure(0, weight=1, uniform="imp")
        lower.columnconfigure(1, weight=1, uniform="imp")
        lower.rowconfigure(0, weight=1)
        self.set_status([("Nothing imported yet.", "muted")])

    def set_status(self, parts: list[tuple[str, str]]) -> None:
        self.status.config(state="normal")
        self.status.delete("1.0", "end")
        for text, tag in parts:
            self.status.insert("end", text, tag)
        self.status.config(state="disabled")

    def refresh(self) -> None:
        result = self.app.result
        if result is None:
            return
        p = result.parse
        parts = [
            ("\u2713 Imported " + os.path.basename(p.path) + "\n", "ok"),
            (f"{p.valid_rows:,} valid rows, {p.error_count:,} skipped, {result.summary.alert_count} alert(s).\n\n", ""),
        ]
        if p.errors:
            parts.append(("Skipped rows:\n", "muted"))
            for issue in p.errors[:12]:
                parts.append((f"{issue}\n", "mono"))
            if p.error_count > 12:
                parts.append((f"\u2026 and {p.error_count - 12} more (see Events \u2192 Skipped rows)\n", "muted"))
        self.set_status(parts)


class SettingsPage(Page):
    title = "Detection settings"
    subtitle = "Tune the thresholds for each rule, then re-run detection on the loaded log."

    FIELDS = [
        ("Repeated failed logins", [
            ("failed_login_threshold", "Failed logins from one source", "attempts"),
            ("failed_login_window", "Within", "seconds"),
        ]),
        ("Possible port scan", [
            ("port_scan_threshold", "Distinct ports on one host", "ports"),
            ("port_scan_window", "Within", "seconds"),
        ]),
        ("Unusual connection volume", [
            ("volume_threshold", "Connections from one source", "connections"),
            ("volume_window", "Within", "seconds"),
        ]),
    ]

    def __init__(self, master, app):
        super().__init__(master, app)
        self.vars: dict[str, tk.StringVar] = {}
        grid = tk.Frame(self.content, bg=COLORS["bg"])
        grid.pack(fill="x")
        for col, (title, fields) in enumerate(self.FIELDS):
            panel = Panel(grid, title)
            panel.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 14, 0))
            grid.columnconfigure(col, weight=1, uniform="settings")
            for key, label, unit in fields:
                tk.Label(panel.body, text=label, bg=COLORS["card"], fg=COLORS["muted"], font=font(9)).pack(anchor="w", pady=(8, 2))
                row = tk.Frame(panel.body, bg=COLORS["card"])
                row.pack(anchor="w")
                var = tk.StringVar(value=str(getattr(app.config_, key)))
                self.vars[key] = var
                ttk.Spinbox(row, from_=1, to=100000, textvariable=var, width=8).pack(side="left")
                tk.Label(row, text=unit, bg=COLORS["card"], fg=COLORS["faint"], font=font(9)).pack(side="left", padx=6)
        actions = tk.Frame(self.content, bg=COLORS["bg"])
        actions.pack(fill="x", pady=16)
        FlatButton(actions, "Apply and re-run detection", self.apply, kind="primary").pack(side="left")
        FlatButton(actions, "Reset to defaults", self.reset).pack(side="left", padx=8)
        self.message = tk.Label(actions, text="", bg=COLORS["bg"], fg=COLORS["muted"], font=font(10))
        self.message.pack(side="left", padx=10)

        about = Panel(self.content, "How the rules work")
        about.pack(fill="x")
        tk.Label(
            about.body,
            justify="left",
            anchor="nw",
            bg=COLORS["card"],
            fg=COLORS["muted"],
            font=font(10),
            wraplength=900,
            text=(
                "\u2022 Repeated failed logins \u2014 flags a source with at least N failed logins inside the window. "
                "Medium at the threshold, High at twice the threshold, Critical if the same source then logs in successfully.\n\n"
                "\u2022 Possible port scan \u2014 flags a source that probes at least N different ports on one host inside the window. "
                "High if it probes 3\u00d7 the threshold or scans more than one host; Critical if both.\n\n"
                "\u2022 Unusual connection volume \u2014 flags a source that makes at least N connections inside the window. "
                "Low at the threshold, Medium at 2\u00d7, High at 5\u00d7."
            ),
        ).pack(fill="x")

    def read_config(self) -> ids.DetectionConfig:
        values = {}
        for key, var in self.vars.items():
            text = var.get().strip()
            if not text.isdigit() or int(text) < 1:
                raise ValueError(f"'{text or 'blank'}' is not valid - every setting must be a whole number of at least 1.")
            values[key] = int(text)
        return ids.DetectionConfig(**values)

    def apply(self) -> None:
        try:
            config = self.read_config()
        except ValueError as exc:
            self.app.notify("error", str(exc))
            return
        self.app.config_ = config
        if self.app.result is not None:
            self.app.rerun()
            self.message.config(text=f"\u2713 Re-ran detection: {self.app.result.summary.alert_count} alert(s).", fg=COLORS["accent"])
        else:
            self.message.config(text="\u2713 Saved. Settings apply to the next log you import.", fg=COLORS["accent"])

    def reset(self) -> None:
        for key, value in asdict(ids.DetectionConfig()).items():
            self.vars[key].set(str(value))
        self.apply()


# --------------------------------------------------------------------------- #
# Main window
# --------------------------------------------------------------------------- #


class SentinelApp(tk.Tk):
    PAGES = [
        ("dashboard", "\u25a6", "Dashboard", DashboardPage),
        ("alerts", "\u26a0", "Alerts", AlertsPage),
        ("events", "\u2261", "Events", EventsPage),
        ("import", "\u2b06", "Import log", ImportPage),
        ("settings", "\u2699", "Settings", SettingsPage),
    ]

    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1280x820")
        self.minsize(1040, 680)
        self.configure(bg=COLORS["bg"])
        self.result: ids.AnalysisResult | None = None
        self.config_ = ids.DetectionConfig()
        self._jobs: "queue.Queue[tuple[str, object]]" = queue.Queue()
        self._busy = False
        self.quiet = False  # set True in tests to suppress pop-up dialogs
        self.current_page = "dashboard"
        self._set_icon()
        self._style()
        self._build()
        self.show_page("dashboard")
        self.bind_all("<Control-o>", lambda e: self.choose_file())
        self.bind_all("<Command-o>", lambda e: self.choose_file())

    # ---- setup ---------------------------------------------------------- #

    def _set_icon(self) -> None:
        try:
            icon = tk.PhotoImage(file=resource_path("assets", "icon.png"))
            self.iconphoto(True, icon)
            self._icon = icon
        except tk.TclError:
            pass

    def _style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background=COLORS["card"], foreground=COLORS["text"], fieldbackground=COLORS["panel"],
                        bordercolor=COLORS["border"], lightcolor=COLORS["border"], darkcolor=COLORS["border"],
                        troughcolor=COLORS["panel"], font=font(10))
        style.configure("Treeview", background=COLORS["card"], fieldbackground=COLORS["card"], foreground=COLORS["text"],
                        rowheight=26, borderwidth=0, font=font(10))
        style.map("Treeview", background=[("selected", COLORS["select"])], foreground=[("selected", COLORS["text"])])
        style.configure("Treeview.Heading", background=COLORS["panel"], foreground=COLORS["muted"], relief="flat",
                        font=font(9, "bold"), padding=(6, 6))
        style.map("Treeview.Heading", background=[("active", COLORS["card_hover"])])
        style.configure("Vertical.TScrollbar", background=COLORS["border"], troughcolor=COLORS["card"], arrowcolor=COLORS["muted"],
                        bordercolor=COLORS["card"], relief="flat")
        style.map("Vertical.TScrollbar", background=[("active", COLORS["faint"])])
        style.configure("TCombobox", fieldbackground=COLORS["panel"], background=COLORS["card"], foreground=COLORS["text"],
                        arrowcolor=COLORS["muted"], padding=4)
        style.map("TCombobox", fieldbackground=[("readonly", COLORS["panel"])], foreground=[("readonly", COLORS["text"])],
                  selectbackground=[("readonly", COLORS["panel"])], selectforeground=[("readonly", COLORS["text"])])
        self.option_add("*TCombobox*Listbox.background", COLORS["panel"])
        self.option_add("*TCombobox*Listbox.foreground", COLORS["text"])
        self.option_add("*TCombobox*Listbox.selectBackground", COLORS["select"])
        style.configure("TEntry", fieldbackground=COLORS["panel"], foreground=COLORS["text"], insertcolor=COLORS["text"], padding=5)
        style.configure("TSpinbox", fieldbackground=COLORS["panel"], foreground=COLORS["text"], arrowcolor=COLORS["muted"],
                        insertcolor=COLORS["text"], padding=5)
        style.configure("TNotebook", background=COLORS["bg"], borderwidth=0, tabmargins=0)
        style.configure("TNotebook.Tab", background=COLORS["bg"], foreground=COLORS["muted"], padding=(10, 6), borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", COLORS["card"])], foreground=[("selected", COLORS["text"])])
        style.configure("Horizontal.TProgressbar", background=COLORS["accent"], troughcolor=COLORS["panel"], borderwidth=0)

    def _build(self) -> None:
        # Title bar
        bar = tk.Frame(self, bg=COLORS["sidebar"], height=56)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        brand = tk.Frame(bar, bg=COLORS["sidebar"], width=220)
        brand.pack(side="left", fill="y")
        brand.pack_propagate(False)
        tk.Label(brand, text="\u25c8", bg=COLORS["sidebar"], fg=COLORS["accent"], font=font(20)).pack(side="left", padx=(18, 8))
        names = tk.Frame(brand, bg=COLORS["sidebar"])
        names.pack(side="left")
        tk.Label(names, text="SENTINEL IDS", bg=COLORS["sidebar"], fg=COLORS["text"], font=font(12, "bold")).pack(anchor="w")
        tk.Label(names, text="Intrusion detection", bg=COLORS["sidebar"], fg=COLORS["faint"], font=font(8)).pack(anchor="w")
        tk.Frame(bar, bg=COLORS["border"], width=1).pack(side="left", fill="y")
        self.file_label = tk.Label(bar, text="No log loaded", bg=COLORS["sidebar"], fg=COLORS["muted"], font=font(10))
        self.file_label.pack(side="left", padx=20)
        self.status_pill = tk.Label(bar, text="  IDLE  ", bg=COLORS["card"], fg=COLORS["muted"], font=font(8, "bold"), padx=6, pady=3)
        self.status_pill.pack(side="right", padx=18)
        FlatButton(bar, "Open log\u2026", self.choose_file, kind="primary").pack(side="right", padx=(0, 4), pady=10)
        tk.Frame(self, bg=COLORS["border"], height=1).pack(fill="x")

        body = tk.Frame(self, bg=COLORS["bg"])
        body.pack(fill="both", expand=True)

        # Sidebar
        side = tk.Frame(body, bg=COLORS["sidebar"], width=220)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="NAVIGATION", bg=COLORS["sidebar"], fg=COLORS["faint"], font=font(8, "bold")).pack(anchor="w", padx=20, pady=(18, 6))
        self.nav: dict[str, NavButton] = {}
        for key, icon, label, _cls in self.PAGES:
            btn = NavButton(side, icon, label, lambda k=key: self.show_page(k))
            btn.pack(fill="x")
            self.nav[key] = btn
        foot = tk.Frame(side, bg=COLORS["sidebar"])
        foot.pack(side="bottom", fill="x", padx=20, pady=16)
        tk.Label(foot, text=f"v{ids.__version__}", bg=COLORS["sidebar"], fg=COLORS["faint"], font=font(8)).pack(anchor="w")
        tk.Label(foot, text="Ctrl+O to open a log", bg=COLORS["sidebar"], fg=COLORS["faint"], font=font(8)).pack(anchor="w")
        tk.Frame(body, bg=COLORS["border"], width=1).pack(side="left", fill="y")

        # Main panel
        self.main_panel = tk.Frame(body, bg=COLORS["bg"])
        self.main_panel.pack(side="left", fill="both", expand=True)
        self.pages: dict[str, Page] = {}
        for key, _icon, _label, cls in self.PAGES:
            page = cls(self.main_panel, self)
            page.place(relx=0, rely=0, relwidth=1, relheight=1)
            self.pages[key] = page

        # Status bar
        tk.Frame(self, bg=COLORS["border"], height=1).pack(fill="x", side="bottom")
        status = tk.Frame(self, bg=COLORS["sidebar"], height=26)
        status.pack(fill="x", side="bottom", before=body)
        self.status_text = tk.Label(status, text="Ready. Open a CSV log to begin.", bg=COLORS["sidebar"], fg=COLORS["muted"], font=font(9))
        self.status_text.pack(side="left", padx=12, pady=3)
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=140)

    # ---- navigation ------------------------------------------------------ #

    def show_page(self, key: str) -> None:
        self.current_page = key
        for k, btn in self.nav.items():
            btn.set_active(k == key)
        self.pages[key].tkraise()

    def show_alert(self, alert_id: str) -> None:
        self.show_page("alerts")
        self.pages["alerts"].select(alert_id)  # type: ignore[attr-defined]

    def set_status(self, text: str) -> None:
        self.status_text.config(text=text)

    def notify(self, kind: str, message: str) -> None:
        self.last_notice = (kind, message)
        if self.quiet:
            return
        show = {"error": messagebox.showerror, "warning": messagebox.showwarning}.get(kind, messagebox.showinfo)
        show(APP_NAME, message, parent=self)

    # ---- loading --------------------------------------------------------- #

    def choose_file(self) -> None:
        if self._busy:
            return
        path = filedialog.askopenfilename(
            parent=self,
            title="Choose a CSV network log",
            filetypes=[("CSV log files", "*.csv"), ("Text logs", "*.txt *.log"), ("All files", "*.*")],
            initialdir=resource_path("sample_logs") if os.path.isdir(resource_path("sample_logs")) else os.getcwd(),
        )
        if path:
            self.load_file(path)

    def load_sample(self, name: str = "sample_attack.csv") -> None:
        path = resource_path("sample_logs", name)
        if not os.path.exists(path):
            self.notify("error", f"The sample log could not be found:\n{path}")
            return
        self.load_file(path)

    def load_file(self, path: str) -> None:
        if self._busy:
            return
        self._busy = True
        self.status_pill.config(text="  ANALYSING  ", bg=COLORS["accent_dim"], fg=COLORS["text"])
        self.set_status(f"Reading {os.path.basename(path)}\u2026")
        self.progress.pack(side="right", padx=12)
        self.progress.start(12)
        config = self.config_

        def work() -> None:
            try:
                self._jobs.put(("ok", ids.analyze_file(path, config)))
            except ids.LogFileError as exc:
                self._jobs.put(("file_error", (path, str(exc))))
            except Exception as exc:  # pragma: no cover - unexpected crash path
                self._jobs.put(("crash", (path, f"{type(exc).__name__}: {exc}")))

        threading.Thread(target=work, daemon=True).start()
        self.after(50, self._poll)

    def _poll(self) -> None:
        try:
            kind, payload = self._jobs.get_nowait()
        except queue.Empty:
            self.after(50, self._poll)
            return
        self._busy = False
        self.progress.stop()
        self.progress.pack_forget()
        if kind == "ok":
            self._apply_result(payload)  # type: ignore[arg-type]
            return
        path, message = payload  # type: ignore[misc]
        self._refresh_status_pill()
        name = os.path.basename(path)
        self.set_status(f"Could not import {name}.")
        self.pages["import"].set_status([  # type: ignore[attr-defined]
            (f"\u2717 Could not import {name}\n", "bad"),
            (message + "\n", ""),
        ])
        title = "Invalid log file" if kind == "file_error" else "Unexpected error"
        self.notify("error", f"{title}: {name}\n\n{message}")

    def _apply_result(self, result: ids.AnalysisResult) -> None:
        self.result = result
        name = os.path.basename(result.parse.path)
        s = result.summary
        self.file_label.config(text=f"{name}   \u00b7   {s.total_events:,} events   \u00b7   {fmt_time(s.first_event)} \u2192 {fmt_time(s.last_event)}",
                               fg=COLORS["text"])
        self._refresh_status_pill()
        for page in self.pages.values():
            page.refresh()
        alerts = s.alert_count
        severe = s.alerts_by_severity.get("Critical", 0) + s.alerts_by_severity.get("High", 0)
        self.nav["alerts"].set_badge(str(alerts) if alerts else "", SEVERITY_COLORS["Critical"] if severe else COLORS["card"])
        skipped = f", {s.invalid_rows} invalid row(s) skipped" if s.invalid_rows else ""
        self.set_status(f"Analysed {s.total_events:,} events from {name}: {alerts} alert(s){skipped}.")
        if self.current_page == "import":
            self.show_page("dashboard")
        if s.invalid_rows:
            sample = "\n".join(str(e) for e in result.parse.errors[:5])
            more = f"\n\u2026 and {s.invalid_rows - 5} more" if s.invalid_rows > 5 else ""
            self.notify(
                "warning",
                f"{s.invalid_rows} row(s) in {name} were skipped because they are not valid:\n\n{sample}{more}\n\n"
                "The remaining rows were analysed. See Events \u2192 Skipped rows for the full list.",
            )

    def _refresh_status_pill(self) -> None:
        if self.result is None:
            self.status_pill.config(text="  IDLE  ", bg=COLORS["card"], fg=COLORS["muted"])
            return
        sev = self.result.summary.alerts_by_severity
        if sev.get("Critical"):
            self.status_pill.config(text="  CRITICAL THREATS  ", bg=SEVERITY_COLORS["Critical"], fg="#1a0507")
        elif sev.get("High"):
            self.status_pill.config(text="  HIGH-RISK ACTIVITY  ", bg=SEVERITY_COLORS["High"], fg="#1f0d02")
        elif self.result.alerts:
            self.status_pill.config(text="  REVIEW ALERTS  ", bg=SEVERITY_COLORS["Medium"], fg="#1f1702")
        else:
            self.status_pill.config(text="  ALL CLEAR  ", bg=COLORS["accent"], fg=COLORS["accent_text"])

    def rerun(self) -> None:
        if self.result is None:
            return
        self._apply_result(ids.analyze(self.result.parse, self.config_))

    # ---- export ---------------------------------------------------------- #

    def _export(self, kind: str, ext: str, label: str, writer: Callable[[str], None]) -> None:
        if self.result is None:
            self.notify("info", "Load a log first - there is nothing to export yet.")
            return
        stem = os.path.splitext(os.path.basename(self.result.parse.path))[0]
        default = f"sentinel_{kind}_{stem}_{datetime.now():%Y%m%d_%H%M}{ext}"
        path = filedialog.asksaveasfilename(
            parent=self, title=f"Export {label}", defaultextension=ext, initialfile=default,
            filetypes=[(label, f"*{ext}"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            writer(path)
        except OSError as exc:
            self.notify("error", f"Could not save the file:\n{exc}")
            return
        self.set_status(f"Exported {label.lower()} to {path}")

    def export_csv(self) -> None:
        self._export("alerts", ".csv", "Alerts CSV", lambda p: ids.export_alerts_csv(self.result.alerts, p))  # type: ignore[union-attr]

    def export_json(self) -> None:
        self._export("report", ".json", "JSON report", lambda p: ids.export_report_json(self.result, p))  # type: ignore[arg-type]

    def export_html(self) -> None:
        self._export("report", ".html", "HTML report", lambda p: ids.export_report_html(self.result, p))  # type: ignore[arg-type]


def enable_high_dpi() -> None:
    if sys.platform.startswith("win"):
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # type: ignore[attr-defined]
        except Exception:
            pass


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv and argv[0] in ("-v", "--version"):
        print(f"{APP_NAME} {ids.__version__}")
        return 0
    enable_high_dpi()
    app = SentinelApp()
    if argv:
        app.after(100, lambda: app.load_file(argv[0]))
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
