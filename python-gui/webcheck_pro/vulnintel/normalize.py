"""Vendor / product name normalisation with confidence.

``PRODUCT_ALIASES`` maps common product names – including every versioned technology the scanner's
``tech_stack`` and ``js_libraries`` modules detect – to their NVD CPE ``vendor:product`` (as used in the
official CPE dictionary) and, where one exists, the package-ecosystem coordinates used by OSV/GHSA. Entries
with an empty vendor/product carry only package coordinates (no verified CPE). This is
a name dictionary (no vulnerability data); unknown names fall back to fuzzy matching against the
vendor/product names present in the local vulnerability database.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

try:
    from rapidfuzz import fuzz, process
except ImportError:  # pragma: no cover
    fuzz = process = None  # type: ignore


def norm_token(s: str) -> str:
    """'Apache HTTP Server' -> 'apache_http_server' (CPE style)."""
    s = (s or "").strip().lower()
    s = re.sub(r"[\s/]+", "_", s)
    s = re.sub(r"[^a-z0-9_.+!-]", "", s)
    return s.strip("_")[:200]


@dataclass(frozen=True)
class ProductId:
    vendor: str
    product: str
    ecosystem: str = ""
    package: str = ""


_A = ProductId
PRODUCT_ALIASES: dict[str, ProductId] = {
    # web servers / platforms
    "apache": _A("apache", "http_server"), "apache http server": _A("apache", "http_server"),
    "apache httpd": _A("apache", "http_server"), "httpd": _A("apache", "http_server"),
    "nginx": _A("f5", "nginx"), "microsoft iis": _A("microsoft", "internet_information_services"),
    "iis": _A("microsoft", "internet_information_services"),
    "litespeed": _A("litespeedtech", "litespeed_web_server"), "caddy": _A("caddyserver", "caddy", "Go", "github.com/caddyserver/caddy/v2"),
    "openresty": _A("openresty", "openresty"), "apache tomcat": _A("apache", "tomcat"), "tomcat": _A("apache", "tomcat"),
    "gunicorn": _A("gunicorn", "gunicorn", "PyPI", "gunicorn"), "kestrel": _A("microsoft", "asp.net_core"),
    "envoy": _A("envoyproxy", "envoy"), "varnish": _A("varnish-cache", "varnish_cache"),
    "openssl": _A("openssl", "openssl"), "mysql": _A("oracle", "mysql"),
    # languages / runtimes
    "php": _A("php", "php"), "python": _A("python", "python"), "ruby": _A("ruby-lang", "ruby"),
    "node.js": _A("nodejs", "node.js"), "nodejs": _A("nodejs", "node.js"), "java": _A("oracle", "jdk"),
    "asp.net": _A("microsoft", "asp.net"),
    # CMS / e-commerce
    "wordpress": _A("wordpress", "wordpress"), "drupal": _A("drupal", "drupal", "Packagist", "drupal/core"),
    "joomla": _A("joomla", "joomla\\!"), "joomla!": _A("joomla", "joomla\\!"), "ghost": _A("ghost", "ghost", "npm", "ghost"),
    "typo3": _A("typo3", "typo3", "Packagist", "typo3/cms-core"), "mediawiki": _A("mediawiki", "mediawiki"),
    "magento": _A("magento", "magento", "Packagist", "magento/community-edition"),
    "prestashop": _A("prestashop", "prestashop", "Packagist", "prestashop/prestashop"),
    "woocommerce": _A("woocommerce", "woocommerce"), "matomo": _A("matomo", "matomo", "Packagist", "matomo/matomo"),
    "hugo": _A("gohugo", "hugo", "Go", "github.com/gohugoio/hugo"), "jekyll": _A("jekyllrb", "jekyll", "RubyGems", "jekyll"),
    "gatsby": _A("gatsbyjs", "gatsby", "npm", "gatsby"),
    # frameworks
    "express": _A("expressjs", "express", "npm", "express"), "next.js": _A("vercel", "next.js", "npm", "next"),
    "nuxt.js": _A("nuxt", "nuxt", "npm", "nuxt"), "django": _A("djangoproject", "django", "PyPI", "django"),
    "flask": _A("palletsprojects", "flask", "PyPI", "flask"), "ruby on rails": _A("rubyonrails", "rails", "RubyGems", "rails"),
    "rails": _A("rubyonrails", "rails", "RubyGems", "rails"), "laravel": _A("laravel", "framework", "Packagist", "laravel/framework"),
    "symfony": _A("sensiolabs", "symfony", "Packagist", "symfony/symfony"),
    "spring": _A("vmware", "spring_framework", "Maven", "org.springframework:spring-core"),
    "spring framework": _A("vmware", "spring_framework", "Maven", "org.springframework:spring-core"),
    "codeigniter": _A("codeigniter", "codeigniter", "Packagist", "codeigniter4/framework"),
    "log4j": _A("apache", "log4j", "Maven", "org.apache.logging.log4j:log4j-core"),
    "log4j-core": _A("apache", "log4j", "Maven", "org.apache.logging.log4j:log4j-core"),
    "apache log4j": _A("apache", "log4j", "Maven", "org.apache.logging.log4j:log4j-core"),
    # JavaScript libraries (js_libraries keys + tech_stack names)
    "jquery": _A("jquery", "jquery", "npm", "jquery"), "jquery ui": _A("jqueryui", "jquery_ui", "npm", "jquery-ui"),
    "jquery-ui": _A("jqueryui", "jquery_ui", "npm", "jquery-ui"),
    "jquery migrate": _A("jquery", "jquery-migrate", "npm", "jquery-migrate"),
    "jquery-migrate": _A("jquery", "jquery-migrate", "npm", "jquery-migrate"),
    "angularjs": _A("angularjs", "angular.js", "npm", "angular"), "angular": _A("angular", "angular", "npm", "@angular/core"),
    "bootstrap": _A("getbootstrap", "bootstrap", "npm", "bootstrap"), "lodash": _A("lodash", "lodash", "npm", "lodash"),
    "underscore": _A("underscorejs", "underscore", "npm", "underscore"),
    "moment": _A("momentjs", "moment", "npm", "moment"), "moment.js": _A("momentjs", "moment", "npm", "moment"),
    "handlebars": _A("handlebarsjs", "handlebars", "npm", "handlebars"), "vue": _A("vuejs", "vue.js", "npm", "vue"),
    "vue.js": _A("vuejs", "vue.js", "npm", "vue"), "react": _A("facebook", "react", "npm", "react"),
    "dompurify": _A("cure53", "dompurify", "npm", "dompurify"), "knockout": _A("knockoutjs", "knockout", "npm", "knockout"),
    "ember": _A("emberjs", "ember.js", "npm", "ember-source"), "backbone": _A("backbonejs", "backbone", "npm", "backbone"),
    "prototype": _A("prototypejs", "prototype"), "svelte": _A("svelte", "svelte", "npm", "svelte"),
    "alpine.js": _A("alpinejs", "alpine.js", "npm", "alpinejs"), "htmx": _A("htmx", "htmx", "npm", "htmx.org"),
    "core-js": _A("core-js_project", "core-js", "npm", "core-js"), "modernizr": _A("modernizr", "modernizr", "npm", "modernizr"),
    "tailwind css": _A("tailwindcss", "tailwindcss", "npm", "tailwindcss"),
    "font awesome": _A("fontawesome", "font_awesome", "npm", "@fortawesome/fontawesome-free"),
}

# retire.js component names (``modules/security/data/retirejs/jsrepository.json``, which ``js_libraries`` /
# ``_retire`` report when no curated key exists) -> npm package. Derived from the repository: its ``npmname``
# where present, otherwise the component name itself when the npm package of that name is the project's own
# (its npm ``repository`` is the project the retire.js advisories point to; checked against
# registry.npmjs.org, 2026-12). No CPE is given (vendor/product empty) unless one was already listed above:
# the NVD CPE dictionary could not be verified for these, so matching uses the npm coordinates (OSV/GHSA).
# Left out on purpose: jquery.prettyPhoto, sessvars, prototypejs, ExtJS (no npm package); pendo (npm "pendo"
# is an unrelated project); swfobject, easyXDM, mootools (npm packages are third-party repackagings);
# DWR (a Java library; npm "dwr" is an unrelated Node port); ember (npm "ember" is not Ember.js; the curated
# alias above maps it to "ember-source").
RETIRE_NPM: dict[str, str] = {
    # npmname from jsrepository.json
    "jquery-ui-dialog": "jquery-ui", "jquery-ui-autocomplete": "jquery-ui", "jquery-ui-tooltip": "jquery-ui",
    "jplayer": "jplayer", "tinymce": "tinymce", "yui": "yui", "backbone.js": "backbone", "mustache.js": "mustache",
    "underscore.js": "underscore", "alasql": "alasql", "jquery.datatables": "datatables.net", "nextjs": "next",
    "froala": "froala-editor", "pdf.js": "pdfjs-dist", "threejs": "three", "highlightjs": "highlight.js",
    "quill": "quill", "protobufjs": "protobufjs",
    # component name == npm package of the same project
    "jquery-validation": "jquery-validation", "jquery-mobile": "jquery-mobile", "jquery.terminal": "jquery.terminal",
    "jquery-deparam": "jquery-deparam", "tableexport.jquery.plugin": "tableexport.jquery.plugin",
    "dojo": "dojo", "dojox": "dojox", "@angular/core": "@angular/core", "plupload": "plupload",
    "react-dom": "react-dom", "react-is": "react-is", "scheduler": "scheduler", "flowplayer": "flowplayer",
    "bootstrap-select": "bootstrap-select", "ckeditor": "ckeditor", "ckeditor5": "ckeditor5", "axios": "axios",
    "markdown-it": "markdown-it", "jszip": "jszip", "chart.js": "chart.js", "highcharts": "highcharts",
    "select2": "select2", "blueimp-file-upload": "blueimp-file-upload", "c3": "c3", "ua-parser-js": "ua-parser-js",
    "mathjax": "mathjax", "pdfobject": "pdfobject", "marked": "marked", "alpinejs": "alpinejs", "echarts": "echarts",
    "zrender": "zrender", "d3": "d3", "video.js": "video.js", "swiper": "swiper", "es-toolkit": "es-toolkit",
    "gsap": "gsap", "preact": "preact",
}
for _name, _pkg in RETIRE_NPM.items():
    _known = next((a for a in PRODUCT_ALIASES.values() if a.ecosystem == "npm" and a.package == _pkg), None)
    PRODUCT_ALIASES.setdefault(_name, _known or _A("", "", "npm", _pkg))
del _name, _pkg, _known


def lookup_alias(name: str) -> ProductId | None:
    key = re.sub(r"\s+", " ", (name or "").strip().lower())
    return PRODUCT_ALIASES.get(key) or PRODUCT_ALIASES.get(key.replace("_", " "))


def fuzzy_best(name: str, candidates: list[str], threshold: float = 88.0) -> tuple[str, float] | None:
    """Best fuzzy candidate (rapidfuzz WRatio on CPE-style tokens) with a 0..1 confidence."""
    if not candidates or not name:
        return None
    q = norm_token(name)
    if process is None:
        return (q, 1.0) if q in candidates else None
    res = process.extractOne(q, candidates, scorer=fuzz.WRatio, score_cutoff=threshold)
    if not res:
        return None
    return res[0], round(float(res[1]) / 100.0, 3)
