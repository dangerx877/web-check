"""Subprocess helper for the QtWebEngine smoke test: loads a visualisation in VizView offscreen and prints
a JSON result line.  Run as: python qt_smoke.py <html-file>"""

import json
import sys
from pathlib import Path


def main() -> int:
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from webcheck_pro.viz.qt import VizView

    app = QApplication.instance() or QApplication(sys.argv[:1])
    view = VizView()
    if not view.has_webengine:
        print(json.dumps({"skip": "no webengine"}))
        return 0
    view.resize(1000, 700)
    view.show()
    result = {}

    def finish(value):
        result["state"] = value
        result["console"] = [m for lvl, m in view.web.page_.console_messages if lvl >= 2]
        print("RESULT " + json.dumps(result))
        app.quit()

    def probe():
        view.web.page().runJavaScript(
            "JSON.stringify({ready: !!(window.WCViz && WCViz.ready), xss: window.__xss === undefined ? null : window.__xss,"
            " canvas: document.querySelectorAll('canvas').length, errors: (window.WCViz && WCViz.errors) || []})",
            0, lambda v: navigate(json.loads(v) if v else None))

    def navigate(state):
        # Scripted navigation away from the document must be blocked by VizPage.acceptNavigationRequest.
        view.web.page().runJavaScript("location.href = 'https://example.invalid/'; 1", 0, lambda _v: None)
        QTimer.singleShot(1000, lambda: (result.__setitem__("url_after_nav", view.web.url().scheme()), finish(state)))

    def on_loaded(ok):
        if "loaded" in result:  # later loadFinished(False) comes from the blocked navigation
            return
        result["loaded"] = ok
        QTimer.singleShot(2500, probe)

    view.loaded.connect(on_loaded)
    path = view.show_html(Path(sys.argv[1]).read_text(encoding="utf-8"))
    result["file_private_dir"] = str(path.parent)
    QTimer.singleShot(30000, lambda: finish("timeout"))
    app.exec()
    return 0


if __name__ == "__main__":
    sys.exit(main())
