"""Vendor / product name normalisation with confidence.

``PRODUCT_ALIASES`` maps common product names – including every versioned technology the scanner's
``tech_stack`` and ``js_libraries`` modules detect – to their NVD CPE ``vendor:product`` (as used in the
official CPE dictionary) and, where one exists, the package-ecosystem coordinates used by OSV/GHSA. This is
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
    "prototype": _A("prototypejs", "prototype", "npm", "prototype"), "svelte": _A("svelte", "svelte", "npm", "svelte"),
    "alpine.js": _A("alpinejs", "alpine.js", "npm", "alpinejs"), "htmx": _A("htmx", "htmx", "npm", "htmx.org"),
    "core-js": _A("core-js_project", "core-js", "npm", "core-js"), "modernizr": _A("modernizr", "modernizr", "npm", "modernizr"),
    "tailwind css": _A("tailwindcss", "tailwindcss", "npm", "tailwindcss"),
    "font awesome": _A("fontawesome", "font_awesome", "npm", "@fortawesome/fontawesome-free"),
}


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
