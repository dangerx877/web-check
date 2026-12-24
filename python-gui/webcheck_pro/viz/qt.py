"""Qt widget for showing the HTML visualisations in the desktop GUI.

``VizView`` wraps a ``QWebEngineView`` when QtWebEngine is available (PySide6-Addons) and falls back to a
plain message + "Open in browser" button otherwise.  Hardening:

* HTML is written to a file in a private temporary directory and loaded from there (``setHtml`` is
  limited to 2 MB and would give the page a ``data:``/``about:`` origin).
* Each view uses its own off-the-record profile with a request interceptor that only lets ``file:``,
  ``data:``, ``blob:`` and ``about:`` requests through, plus the explicitly allowed map tile hosts.
* JavaScript clipboard access, window opening, plugins, fullscreen, screen capture and remote access
  from local content (unless tile hosts are allowed) are disabled.
* Navigation away from the generated document is blocked; clicked ``http``/``https`` links (including
  ``target=_blank``) open in the system browser.  PNG exports go through a save dialog.
"""

from __future__ import annotations

import atexit
import shutil
import tempfile
import uuid
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlsplit

from PySide6.QtCore import QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QHBoxLayout, QPushButton, QStackedWidget, QTextBrowser, QVBoxLayout, QWidget

try:  # QtWebEngine ships in PySide6-Addons and may be missing (or fail to start, e.g. no GPU/sandbox).
    from PySide6.QtWebEngineCore import (QWebEnginePage, QWebEngineProfile, QWebEngineSettings,
                                         QWebEngineUrlRequestInterceptor)
    from PySide6.QtWebEngineWidgets import QWebEngineView
    HAVE_WEBENGINE = True
except Exception:  # pragma: no cover - depends on installation
    HAVE_WEBENGINE = False

_TEMP_DIR: Path | None = None
_LOCAL_SCHEMES = {"file", "data", "blob", "about", "qrc"}


def private_temp_dir() -> Path:
    """Per-process private temporary directory (created with 0700 on POSIX), removed at exit."""
    global _TEMP_DIR
    if _TEMP_DIR is None or not _TEMP_DIR.exists():
        _TEMP_DIR = Path(tempfile.mkdtemp(prefix="wcviz-"))
        atexit.register(shutil.rmtree, _TEMP_DIR, True)
    return _TEMP_DIR


def write_temp_html(html: str, name: str | None = None) -> Path:
    path = private_temp_dir() / (name or f"viz-{uuid.uuid4().hex}.html")
    path.write_text(html, encoding="utf-8")
    return path


def _host_patterns(hosts: Iterable[str]) -> list[tuple[str, str]]:
    """Normalise allowed hosts (``https://tile.example`` / ``https://*.tile.example``) to (scheme, host)."""
    out = []
    for h in hosts or ():
        parts = urlsplit(h if "://" in h else "https://" + h)
        if parts.scheme in ("http", "https") and parts.netloc:
            out.append((parts.scheme, parts.netloc.lower()))
    return out


def url_allowed(url: str, allowed_hosts: Iterable[tuple[str, str]]) -> bool:
    """Request policy used by the interceptor (pure function, unit-tested)."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme in _LOCAL_SCHEMES:
        return True
    if scheme not in ("http", "https"):
        return False
    netloc = parts.netloc.lower()
    for s, host in allowed_hosts:
        if s != scheme:
            continue
        if host.startswith("*."):
            if netloc.endswith(host[1:]) and netloc.count(".") >= host.count("."):
                return True
        elif netloc == host:
            return True
    return False


if HAVE_WEBENGINE:

    class _Interceptor(QWebEngineUrlRequestInterceptor):
        def __init__(self, parent=None):
            super().__init__(parent)
            self.allowed: list[tuple[str, str]] = []

        def interceptRequest(self, info):  # noqa: N802 (Qt API)
            url = info.requestUrl().toString()
            if not url_allowed(url, self.allowed):
                info.block(True)

    class _ExternalLinkPage(QWebEnginePage):
        """Throw-away page for ``target=_blank`` links: forwards http(s) URLs to the system browser."""

        def acceptNavigationRequest(self, url, nav_type, is_main_frame):  # noqa: N802
            if url.scheme() in ("http", "https"):
                QDesktopServices.openUrl(url)
            self.deleteLater()
            return False

    class VizPage(QWebEnginePage):
        external_link = Signal(QUrl)

        def __init__(self, profile, parent=None):
            super().__init__(profile, parent)
            self.document_url: QUrl | None = None
            self.console_messages: list[tuple[int, str]] = []

        def acceptNavigationRequest(self, url, nav_type, is_main_frame):  # noqa: N802
            if not is_main_frame:
                return url.scheme() in ("about", "data", "blob")
            if self.document_url is not None and url.isLocalFile() and \
                    url.toLocalFile() == self.document_url.toLocalFile():
                return True
            if url.scheme() in ("http", "https") and nav_type == QWebEnginePage.NavigationType.NavigationTypeLinkClicked:
                self.external_link.emit(url)
                QDesktopServices.openUrl(url)
            return False

        def createWindow(self, _type):  # noqa: N802
            return _ExternalLinkPage(self.profile(), self)

        def javaScriptConsoleMessage(self, level, message, line, source):  # noqa: N802
            self.console_messages.append((int(level.value) if hasattr(level, "value") else int(level), message))
            if len(self.console_messages) > 500:
                del self.console_messages[:100]

    class _WebView(QWebEngineView):
        def __init__(self, parent=None):
            super().__init__(parent)
            self.profile_ = QWebEngineProfile(self)  # off-the-record, private to this view
            self.profile_.setHttpCacheType(QWebEngineProfile.HttpCacheType.MemoryHttpCache)
            self.profile_.setPersistentCookiesPolicy(QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies)
            self.interceptor = _Interceptor(self)
            self.profile_.setUrlRequestInterceptor(self.interceptor)
            self.profile_.downloadRequested.connect(self._on_download)
            self.page_ = VizPage(self.profile_, self)
            self.setPage(self.page_)
            # Children are destroyed in creation order; the page must go before its profile.
            self.profile_.setParent(None)
            self.profile_.setParent(self)
            s = self.page_.settings()
            A = QWebEngineSettings.WebAttribute
            for attr, value in ((A.JavascriptEnabled, True), (A.JavascriptCanAccessClipboard, False),
                                (A.JavascriptCanPaste, False), (A.JavascriptCanOpenWindows, False),
                                (A.LocalContentCanAccessRemoteUrls, False), (A.LocalContentCanAccessFileUrls, True),
                                (A.PluginsEnabled, False), (A.FullScreenSupportEnabled, False),
                                (A.ScreenCaptureEnabled, False), (A.LocalStorageEnabled, False),
                                (A.HyperlinkAuditingEnabled, False), (A.AllowRunningInsecureContent, False),
                                (A.DnsPrefetchEnabled, False), (A.PdfViewerEnabled, False),
                                (A.NavigateOnDropEnabled, False), (A.ErrorPageEnabled, False)):
                s.setAttribute(attr, value)

        def set_allowed_hosts(self, hosts: Iterable[str]) -> None:
            self.interceptor.allowed = _host_patterns(hosts)
            self.page_.settings().setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls,
                                               bool(self.interceptor.allowed))

        def _on_download(self, item):
            from PySide6.QtWidgets import QFileDialog
            suggested = item.downloadFileName() or "visualisation.png"
            path, _ = QFileDialog.getSaveFileName(self, "Save image", suggested, "PNG image (*.png);;All files (*)")
            if not path:
                item.cancel()
                return
            p = Path(path)
            item.setDownloadDirectory(str(p.parent))
            item.setDownloadFileName(p.name)
            item.accept()


class VizView(QWidget):
    """Shows a visualisation HTML document; degrades to a message + "Open in browser" button."""

    loaded = Signal(bool)

    def __init__(self, parent: QWidget | None = None, *, force_fallback: bool = False):
        super().__init__(parent)
        self._path: Path | None = None
        self._stack = QStackedWidget(self)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self._stack)
        self.web = None
        if HAVE_WEBENGINE and not force_fallback:
            try:
                self.web = _WebView(self)
                self.web.loadFinished.connect(self.loaded)
                self._stack.addWidget(self.web)
            except Exception:  # pragma: no cover - WebEngine failed to initialise
                self.web = None
        self._fallback = QWidget(self)
        fl = QVBoxLayout(self._fallback)
        self._message = QTextBrowser(self._fallback)
        self._message.setOpenLinks(False)
        self._message.setPlainText(
            "Interactive visualisations need QtWebEngine (PySide6-Addons), which is not available.\n"
            "The visualisation has been saved as a standalone HTML file; open it in your web browser.")
        fl.addWidget(self._message)
        row = QHBoxLayout()
        self.open_button = QPushButton("Open in browser", self._fallback)
        self.open_button.setEnabled(False)
        self.open_button.clicked.connect(self.open_in_browser)
        row.addStretch(1)
        row.addWidget(self.open_button)
        fl.addLayout(row)
        self._stack.addWidget(self._fallback)
        self._stack.setCurrentWidget(self.web if self.web is not None else self._fallback)

    @property
    def has_webengine(self) -> bool:
        return self.web is not None

    @property
    def current_file(self) -> Path | None:
        return self._path

    def show_html(self, html: str, *, allowed_hosts: Iterable[str] | None = None) -> Path:
        """Display *html* (a document from ``webcheck_pro.viz``). ``allowed_hosts`` are remote origins the
        page may load images from (e.g. ``["https://tile.openstreetmap.org"]`` for map tiles); by default
        they are taken from the document's CSP ``img-src`` (only maps declare any)."""
        if allowed_hosts is None:
            allowed_hosts = map_allowed_hosts(html)
        old = self._path
        self._path = write_temp_html(html)
        if old is not None and old != self._path:
            try:
                old.unlink()
            except OSError:
                pass
        self.open_button.setEnabled(True)
        if self.web is not None:
            self.web.set_allowed_hosts(allowed_hosts)
            url = QUrl.fromLocalFile(str(self._path))
            self.web.page_.document_url = url
            self.web.load(url)
        return self._path

    def open_in_browser(self) -> bool:
        if self._path is None:
            return False
        return QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._path)))

    def clear(self) -> None:
        if self.web is not None:
            self.web.page_.document_url = None
            self.web.setUrl(QUrl("about:blank"))
        if self._path is not None:
            try:
                self._path.unlink()
            except OSError:
                pass
        self._path = None
        self.open_button.setEnabled(False)


def map_allowed_hosts(html: str) -> list[str]:
    """Extract the remote ``img-src`` origins from a generated document's CSP (for :meth:`VizView.show_html`)."""
    from ._core import extract_csp
    csp = extract_csp(html) or ""
    for directive in csp.split(";"):
        parts = directive.strip().split()
        if parts and parts[0] == "img-src":
            return [p for p in parts[1:] if p.startswith(("http://", "https://"))]
    return []
