"""Home dashboard: live figures from every subsystem rendered with ``viz.build_dashboard_html``; the
widget selection / order is saved per user in the GUI preferences."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QHBoxLayout, QListWidget, QListWidgetItem,
                               QVBoxLayout, QWidget)

from ..tables import fmt_value
from .base import Page, card, make_viz, plain, viz_theme

#: id -> title (order = default layout)
WIDGETS = {
    "kpi_open": "Open vulnerability matches",
    "kpi_kev": "Known-exploited (KEV) open",
    "kpi_jobs": "Active jobs",
    "kpi_orgs": "Organisations researched",
    "kpi_review": "Entity matches awaiting review",
    "sev": "Open matches by severity",
    "pri": "Matches by priority",
    "jobs": "Recent jobs",
    "crawls": "Recent crawls",
    "top": "Top-priority matches",
}
DEFAULT_LAYOUT = list(WIDGETS)


def collect(ctx: Any) -> dict[str, Any]:
    """Gather dashboard data from the services (runs in a worker thread). Missing modules are skipped."""
    p = ctx.platform
    data: dict[str, Any] = {"errors": {}}
    jobs = p.jobs.list(limit=15)
    data["jobs"] = [[j.id, j.kind, j.status, f"{(j.progress or 0) * 100:.0f}%", fmt_value(j.created_at)] for j in jobs]
    data["active_jobs"] = len(p.jobs.list(status=["queued", "running"], limit=1000))
    for name, fn in (("vuln", lambda: ctx.service("vulnintel").risk_summary(principal=ctx.principal)),
                     ("crawls", lambda: ctx.service("crawler").list_crawls(limit=10)),
                     ("orgs", lambda: len(ctx.service("research").list_organisations(limit=100000,
                                                                                     principal=ctx.principal))),
                     ("review", lambda: ctx.service("analysis").count_candidates("pending"))):
        try:
            data[name] = fn()
        except Exception as e:  # noqa: BLE001 - one module must not break the dashboard
            data["errors"][name] = f"{type(e).__name__}: {e}"
    return data


def build_widgets(data: dict[str, Any], layout: list[str]) -> list[dict[str, Any]]:
    v = data.get("vuln") or {}
    out = []
    for wid in layout:
        title = WIDGETS.get(wid)
        if not title:
            continue
        if wid == "kpi_open" and v:
            out.append({"id": wid, "type": "kpi", "title": title, "data": {"value": v.get("open_matches", 0),
                        "label": f"{v.get('assets', 0)} assets, {v.get('components', 0)} components",
                        "severity": "high" if v.get("open_matches") else None}})
        elif wid == "kpi_kev" and v:
            out.append({"id": wid, "type": "kpi", "title": title, "data": {
                "value": v.get("kev_open", 0), "label": f"{v.get('overdue_kev', 0)} past CISA due date",
                "severity": "critical" if v.get("kev_open") else None}})
        elif wid == "kpi_jobs":
            out.append({"id": wid, "type": "kpi", "title": title, "data": {"value": data.get("active_jobs", 0),
                                                                           "label": "queued or running"}})
        elif wid == "kpi_orgs" and "orgs" in data:
            out.append({"id": wid, "type": "kpi", "title": title, "data": {"value": data["orgs"]}})
        elif wid == "kpi_review" and "review" in data:
            out.append({"id": wid, "type": "kpi", "title": title, "data": {"value": data["review"],
                                                                           "label": "human verification queue"}})
        elif wid == "sev" and v:
            from webcheck_pro.viz import severity_counts_chart
            out.append({"id": wid, "type": "bar", "title": title,
                        "data": severity_counts_chart({k: n for k, n in (v.get("by_severity") or {}).items()})})
        elif wid == "pri" and v:
            pri = v.get("by_priority") or {}
            out.append({"id": wid, "type": "pie", "title": title,
                        "data": {"items": [{"name": k, "value": n} for k, n in pri.items() if n]}})
        elif wid == "jobs":
            out.append({"id": wid, "type": "table", "title": title, "colspan": 6, "data": {
                "columns": ["ID", "Kind", "Status", "Progress", "Created"], "rows": data.get("jobs", [])}})
        elif wid == "crawls" and "crawls" in data:
            out.append({"id": wid, "type": "table", "title": title, "colspan": 6, "data": {
                "columns": ["ID", "Site", "Status", "Pages", "Finished"],
                "rows": [[c["id"], c["site"], c["status"], c.get("pages") or 0, fmt_value(c.get("finished_at"))]
                         for c in data["crawls"]]}})
        elif wid == "top" and v:
            out.append({"id": wid, "type": "table", "title": title, "colspan": 12, "data": {
                "columns": ["Priority", "Vulnerability", "Severity", "Asset", "Component"],
                "rows": [[m.get("priority_label"), m.get("vuln_id"), m.get("severity"), m.get("asset"),
                          m.get("component")] for m in v.get("top") or []], "severity_column": 2}})
    return out


class LayoutDialog(QDialog):
    def __init__(self, layout: list[str], parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Customise dashboard")
        lay = QVBoxLayout(self)
        lay.addWidget(plain("Tick the widgets to show; drag to reorder.", "Muted"))
        self.list = QListWidget()
        self.list.setDragDropMode(QListWidget.InternalMove)
        for wid in layout + [w for w in WIDGETS if w not in layout]:
            it = QListWidgetItem(WIDGETS[wid])
            it.setData(Qt.UserRole, wid)
            it.setFlags(it.flags() | Qt.ItemIsUserCheckable | Qt.ItemIsDragEnabled)
            it.setCheckState(Qt.Checked if wid in layout else Qt.Unchecked)
            self.list.addItem(it)
        lay.addWidget(self.list)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel | QDialogButtonBox.RestoreDefaults)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        bb.button(QDialogButtonBox.RestoreDefaults).clicked.connect(self._defaults)
        lay.addWidget(bb)

    def _defaults(self) -> None:
        for i in range(self.list.count()):
            self.list.item(i).setCheckState(Qt.Checked)

    def layout_ids(self) -> list[str]:
        return [self.list.item(i).data(Qt.UserRole) for i in range(self.list.count())
                if self.list.item(i).checkState() == Qt.Checked]


class HomePage(Page):
    key = "home"
    title = "Dashboard"
    subtitle = "Live overview of your vulnerability posture, research, crawls and background work."

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.data: dict[str, Any] | None = None
        self.widgets: list[dict] = []
        self.add_header_button("Customise…", self.customise, "Choose and reorder dashboard widgets")
        self.add_header_button("Refresh", self.refresh)
        self.cards_box = QWidget()
        cards = QHBoxLayout(self.cards_box)
        cards.setContentsMargins(0, 0, 0, 0)
        self.cards = {}
        for key, label in (("open", "Open matches"), ("kev", "KEV open"), ("jobs", "Active jobs"),
                           ("orgs", "Organisations"), ("review", "Awaiting review")):
            f, v = card(label, "–")
            self.cards[key] = v
            cards.addWidget(f)
        self.root.addWidget(self.cards_box)
        self.viz = make_viz(ctx)
        # the HTML dashboard has its own KPI tiles; the native cards are the no-WebEngine fallback
        self.cards_box.setVisible(not getattr(self.viz, "has_webengine", False))
        self.root.addWidget(self.viz, 1)
        self.notes = plain("", "Muted", wrap=True)
        self.root.addWidget(self.notes)

    @property
    def pref_key(self) -> str:
        return f"dashboard.{self.ctx.username}"

    def layout(self) -> list[str]:  # type: ignore[override]
        saved = self.ctx.prefs.get(self.pref_key)
        return [w for w in saved if w in WIDGETS] if isinstance(saved, list) else list(DEFAULT_LAYOUT)

    def customise(self) -> None:
        dlg = LayoutDialog(self.layout(), self)
        if dlg.exec() == QDialog.Accepted:
            self.set_layout(dlg.layout_ids())

    def set_layout(self, ids: list[str]) -> None:
        self.ctx.prefs.set(self.pref_key, ids)
        if self.data is not None:
            self.render()

    def refresh(self) -> None:
        def done(data: dict) -> None:
            self.data = data
            self.render()

        self.ctx.run(self, lambda: collect(self.ctx), done, title="Could not load dashboard")

    def render(self) -> None:
        from webcheck_pro import viz
        d = self.data or {}
        v = d.get("vuln") or {}
        self.cards["open"].setText(str(v.get("open_matches", "–")))
        self.cards["kev"].setText(str(v.get("kev_open", "–")))
        self.cards["jobs"].setText(str(d.get("active_jobs", 0)))
        self.cards["orgs"].setText(str(d.get("orgs", "–")))
        self.cards["review"].setText(str(d.get("review", "–")))
        self.widgets = build_widgets(d, self.layout())
        html = viz.build_dashboard_html({"title": "WebCheck Pro overview", "widgets": self.widgets},
                                        theme=viz_theme(self.ctx), inline=False)
        self.viz.show_html(html)
        errs = d.get("errors") or {}
        self.notes.setText(("Unavailable: " + "; ".join(f"{k}: {e}" for k, e in errs.items())) if errs else "")
