"""Technology fingerprinting with an embedded, Wappalyzer-style signature database.

The rule *format* follows the open Wappalyzer / webappanalyzer convention (headers, cookies, meta, html,
scriptSrc, implies, excludes and a ``\\;confidence:N`` pattern suffix), but every rule below was written for
this project: no rules were copied from the GPL-licensed webappanalyzer data.

Accuracy rules used here:
* a pattern that is common outside the technology (a generic cookie name, an ``X-Runtime`` header, a
  string that also appears in page text) carries a low confidence; a technology's confidence is the sum of
  its distinct matched patterns, capped at 100; implied technologies inherit the lower of the parent's and
  the implication's confidence;
* URL-ish rules (``urls``) are matched against resource URLs (script/link/img/iframe), not page text, and
  ``js`` rules against inline ``<script>`` bodies, so a blog post that *mentions* ``/wp-content/`` is not a
  WordPress site;
* a version is taken from the most reliable source (header/meta > script URL > markup) and never from a
  file that only *belongs to* the product (e.g. jQuery's ``?ver=`` inside ``/wp-includes/``).
"""

from __future__ import annotations

import re
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register
from webcheck_pro.modules._util import main_page_html

MAX_HTML_SCAN = 600_000
MAX_INLINE_JS = 400_000
V = r"v?(\d+(?:\.\d+){0,3})"   # version capture (bounded, no nested quantifiers)
LV = r"(\d+\.\d+(?:\.\d+)?)"    # library version in a URL (at least major.minor)

# Each signature: name, cat, and any of
#   headers{name: regex}  cookies[regex on cookie name]  meta{name: regex}
#   html[regex on raw markup]  js[regex on inline script bodies]
#   scripts[regex on <script src>]  urls[regex on script/link/img/iframe URLs]
#   implies[names]  excludes[names]
# A pattern may end with "\;confidence:N" (default 100). The first non-empty capture group is the version.
SIGNATURES: list[dict[str, Any]] = [
    # --- CMS ---
    {"name": "WordPress", "cat": "CMS", "meta": {"generator": r"^WordPress ?" + V + "?"},
     "urls": [r"/wp-content/(?:themes|plugins|uploads)/", r"/wp-includes/"],
     "scripts": [r"/wp-includes/js/wp-emoji-release\.min\.js\?ver=" + V],
     "headers": {"link": r"rel=\"https://api\.w\.org/\"", "x-pingback": r"/xmlrpc\.php"},
     "implies": ["PHP", "MySQL\\;confidence:50"]},
    {"name": "Drupal", "cat": "CMS", "meta": {"generator": r"^Drupal ?" + V + "?"},
     "headers": {"x-generator": r"Drupal ?" + V + "?", "x-drupal-cache": r"", "x-drupal-dynamic-cache": r""},
     "urls": [r"/sites/(?:default|all)/(?:files|themes|modules)/"],
     "js": [r"Drupal\.settings", r"drupalSettings"], "html": [r"data-drupal-selector="], "implies": ["PHP"]},
    {"name": "Joomla", "cat": "CMS", "meta": {"generator": r"^Joomla!? ?" + V + "?"},
     "urls": [r"/media/jui/", r"/media/system/js/"], "html": [r"/components/com_[a-z]+/\;confidence:50"],
     "implies": ["PHP"]},
    {"name": "Ghost", "cat": "CMS", "meta": {"generator": r"^Ghost ?" + V + "?"}, "headers": {"x-ghost-cache-status": r""},
     "implies": ["Node.js"]},
    {"name": "TYPO3", "cat": "CMS", "meta": {"generator": r"TYPO3 ?" + V + "?"}, "urls": [r"/typo3(?:conf|temp)/"],
     "implies": ["PHP"]},
    {"name": "Wix", "cat": "CMS", "meta": {"generator": r"Wix\.com"}, "headers": {"x-wix-request-id": r""},
     "urls": [r"static\.wixstatic\.com", r"static\.parastorage\.com"]},
    {"name": "Squarespace", "cat": "CMS", "urls": [r"static1?\.squarespace\.com"], "headers": {"server": r"Squarespace"}},
    {"name": "Webflow", "cat": "CMS", "meta": {"generator": r"Webflow"}, "html": [r"data-wf-page="],
     "urls": [r"assets(?:-global)?\.website-files\.com"]},
    {"name": "MediaWiki", "cat": "CMS", "meta": {"generator": r"^MediaWiki ?" + V + "?"}, "implies": ["PHP"]},
    {"name": "Craft CMS", "cat": "CMS", "headers": {"x-powered-by": r"Craft CMS"}, "cookies": [r"^CraftSessionId$"],
     "implies": ["PHP"]},
    {"name": "Umbraco", "cat": "CMS", "headers": {"x-umbraco-version": V}, "urls": [r"/umbraco/"],
     "implies": ["ASP.NET"]},
    {"name": "Plone", "cat": "CMS", "meta": {"generator": r"^Plone"}, "implies": ["Python"]},
    {"name": "Discourse", "cat": "Forum", "meta": {"generator": r"^Discourse ?" + V + "?"}, "implies": ["Ruby on Rails"]},
    {"name": "phpBB", "cat": "Forum", "cookies": [r"^phpbb3?_[a-z0-9]+_(?:u|sid|k)$"], "implies": ["PHP"]},
    {"name": "Moodle", "cat": "LMS", "cookies": [r"^MoodleSession"], "implies": ["PHP"]},
    {"name": "Adobe Experience Manager", "cat": "CMS", "urls": [r"/etc\.clientlibs/", r"/etc/designs/\;confidence:50"],
     "implies": ["Java"]},
    {"name": "Blogger", "cat": "Blog", "meta": {"generator": r"^Blogger$"}, "urls": [r"\.blogblog\.com/"]},
    # --- Static site generators / docs ---
    {"name": "Hugo", "cat": "Static site generator", "meta": {"generator": r"^Hugo ?" + V + "?"}},
    {"name": "Jekyll", "cat": "Static site generator", "meta": {"generator": r"^Jekyll ?" + V + "?"}},
    {"name": "Hexo", "cat": "Static site generator", "meta": {"generator": r"^Hexo ?" + V + "?"}},
    {"name": "Eleventy", "cat": "Static site generator", "meta": {"generator": r"^Eleventy ?" + V + "?"}},
    {"name": "Astro", "cat": "Web framework", "meta": {"generator": r"^Astro ?" + V + "?"}, "html": [r"<astro-island\b"]},
    {"name": "Docusaurus", "cat": "Static site generator", "meta": {"generator": r"^Docusaurus ?" + V + "?"},
     "implies": ["React"]},
    {"name": "VuePress", "cat": "Static site generator", "meta": {"generator": r"^VuePress ?" + V + "?"},
     "implies": ["Vue.js"]},
    {"name": "Gatsby", "cat": "Static site generator", "meta": {"generator": r"^Gatsby ?" + V + "?"},
     "html": [r"id=\"___gatsby\""], "implies": ["React"]},
    # --- E-commerce ---
    {"name": "Shopify", "cat": "E-commerce", "headers": {"x-shopid": r"", "x-shopify-stage": r"", "x-sorting-hat-shopid": r""},
     "urls": [r"cdn\.shopify\.com/"], "js": [r"Shopify\.theme"]},
    {"name": "WooCommerce", "cat": "E-commerce", "urls": [r"/wp-content/plugins/woocommerce/"],
     "meta": {"generator": r"^WooCommerce ?" + V + "?"}, "implies": ["WordPress"]},
    {"name": "Magento", "cat": "E-commerce", "cookies": [r"^frontend$\;confidence:25", r"^mage-cache-"],
     "js": [r"Mage\.Cookies"], "urls": [r"/static/version\d+/frontend/"], "implies": ["PHP"]},
    {"name": "PrestaShop", "cat": "E-commerce", "meta": {"generator": r"PrestaShop"}, "cookies": [r"^PrestaShop-"],
     "implies": ["PHP"]},
    {"name": "BigCommerce", "cat": "E-commerce", "urls": [r"cdn\d*\.bigcommerce\.com"]},
    # --- Web servers ---
    {"name": "Apache", "cat": "Web server", "headers": {"server": r"^Apache(?![-\w])(?:/" + V + ")?"}},
    {"name": "nginx", "cat": "Web server", "headers": {"server": r"^nginx(?:/" + V + ")?"}},
    {"name": "Microsoft IIS", "cat": "Web server", "headers": {"server": r"^Microsoft-IIS(?:/" + V + ")?"},
     "implies": ["Windows Server"]},
    {"name": "Microsoft HTTPAPI", "cat": "Web server", "headers": {"server": r"^Microsoft-HTTPAPI(?:/" + V + ")?"},
     "implies": ["Windows Server"]},
    {"name": "LiteSpeed", "cat": "Web server", "headers": {"server": r"^LiteSpeed"}},
    {"name": "Caddy", "cat": "Web server", "headers": {"server": r"^Caddy"}},
    {"name": "OpenResty", "cat": "Web server", "headers": {"server": r"^openresty(?:/" + V + ")?"}, "implies": ["nginx"]},
    {"name": "Tengine", "cat": "Web server", "headers": {"server": r"^Tengine(?:/" + V + ")?"}},
    {"name": "lighttpd", "cat": "Web server", "headers": {"server": r"^lighttpd(?:/" + V + ")?"}},
    {"name": "Jetty", "cat": "Web server", "headers": {"server": r"^Jetty\(" + V + r"?"}, "implies": ["Java"]},
    {"name": "Apache Tomcat", "cat": "Web server", "headers": {"server": r"^Apache-Coyote|^Apache Tomcat(?:/" + V + ")?"},
     "implies": ["Java"]},
    {"name": "Gunicorn", "cat": "Web server", "headers": {"server": r"^gunicorn(?:/" + V + ")?"}, "implies": ["Python"]},
    {"name": "Uvicorn", "cat": "Web server", "headers": {"server": r"^uvicorn"}, "implies": ["Python"]},
    {"name": "Werkzeug", "cat": "Web server", "headers": {"server": r"^Werkzeug(?:/" + V + ")?"},
     "implies": ["Python", "Flask\\;confidence:50"]},
    {"name": "Kestrel", "cat": "Web server", "headers": {"server": r"^Kestrel"}, "implies": ["ASP.NET"]},
    {"name": "Phusion Passenger", "cat": "Web server",
     "headers": {"server": r"Phusion[ _]Passenger(?:\)? ?" + V + ")?", "x-powered-by": r"Phusion Passenger(?: " + V + ")?"}},
    {"name": "Envoy", "cat": "Reverse proxy", "headers": {"server": r"^envoy", "x-envoy-upstream-service-time": r""}},
    {"name": "Traefik", "cat": "Reverse proxy", "headers": {"server": r"^Traefik"}},
    # --- Languages / frameworks ---
    {"name": "PHP", "cat": "Programming language", "headers": {"x-powered-by": r"\bPHP(?:/" + V + ")?",
                                                              "server": r"\bPHP/" + V},
     "cookies": [r"^PHPSESSID$"]},
    {"name": "ASP.NET", "cat": "Web framework", "headers": {"x-aspnet-version": V, "x-powered-by": r"ASP\.NET"},
     "cookies": [r"^ASP\.NET_SessionId$", r"^\.AspNetCore\.", r"^\.ASPXAUTH$"], "html": [r"name=\"__VIEWSTATE\""]},
    {"name": "ASP.NET MVC", "cat": "Web framework", "headers": {"x-aspnetmvc-version": V}, "implies": ["ASP.NET"]},
    {"name": "Java", "cat": "Programming language", "cookies": [r"^JSESSIONID$"]},
    {"name": "Python", "cat": "Programming language", "headers": {"server": r"\bPython/" + V}},
    {"name": "Express", "cat": "Web framework", "headers": {"x-powered-by": r"^Express"}, "implies": ["Node.js"]},
    {"name": "Node.js", "cat": "Programming language", "headers": {"x-powered-by": r"Node\.?js"}},
    {"name": "Next.js", "cat": "Web framework", "headers": {"x-powered-by": r"^Next\.js ?" + V + "?", "x-nextjs-cache": r""},
     "html": [r"id=\"__next\"\;confidence:50"], "urls": [r"/_next/static/"], "js": [r"__NEXT_DATA__"],
     "implies": ["React"]},
    {"name": "Nuxt.js", "cat": "Web framework", "html": [r"id=\"__nuxt\""], "urls": [r"/_nuxt/"],
     "js": [r"window\.__NUXT__"], "implies": ["Vue.js"]},
    {"name": "SvelteKit", "cat": "Web framework", "html": [r"data-sveltekit-"], "urls": [r"/_app/immutable/"],
     "implies": ["Svelte"]},
    {"name": "Remix", "cat": "Web framework", "js": [r"window\.__remixContext"], "implies": ["React"]},
    {"name": "Django", "cat": "Web framework", "cookies": [r"^csrftoken$\;confidence:50", r"^django_language$"],
     "html": [r"name=\"csrfmiddlewaretoken\""], "implies": ["Python"]},
    {"name": "Flask", "cat": "Web framework", "implies": ["Python"]},
    {"name": "Ruby on Rails", "cat": "Web framework", "cookies": [r"^_[a-z0-9_]+_session$\;confidence:25"],
     "meta": {"csrf-param": r"^authenticity_token$"}, "headers": {"x-runtime": r"^\d+\.\d+$\;confidence:25"},
     "implies": ["Ruby"]},
    {"name": "Laravel", "cat": "Web framework", "cookies": [r"^laravel_session$", r"^XSRF-TOKEN$\;confidence:25"],
     "implies": ["PHP"]},
    {"name": "Symfony", "cat": "Web framework", "headers": {"x-debug-token": r"", "x-debug-token-link": r""},
     "implies": ["PHP"]},
    {"name": "Spring", "cat": "Web framework", "headers": {"x-application-context": r""}, "implies": ["Java"]},
    {"name": "CodeIgniter", "cat": "Web framework", "cookies": [r"^ci_session$"], "implies": ["PHP"]},
    {"name": "Strapi", "cat": "CMS", "headers": {"x-powered-by": r"^Strapi"}, "implies": ["Node.js"]},
    # --- JavaScript libraries / frameworks ---
    {"name": "jQuery", "cat": "JavaScript library",
     "scripts": [r"/jquery[.-]" + LV + r"(?:\.slim)?(?:\.min)?\.js", r"/jquery/" + LV + r"/jquery(?:\.slim)?(?:\.min)?\.js",
                 r"/jquery@" + LV + r"/", r"/jquery(?:\.slim)?(?:\.min)?\.js\?ver=" + LV,
                 r"/jquery(?:\.slim)?(?:\.min)?\.js(?:[?#]|$)"],
     "excludes": []},
    {"name": "jQuery UI", "cat": "JavaScript library",
     "scripts": [r"/jquery-ui[.-]" + LV, r"/jqueryui/" + LV + "/", r"/jquery-ui@" + LV + "/",
                 r"/jquery-ui(?:\.custom)?(?:\.min)?\.js"], "implies": ["jQuery"]},
    {"name": "jQuery Migrate", "cat": "JavaScript library",
     "scripts": [r"/jquery-migrate[.-]" + LV, r"/jquery-migrate(?:\.min)?\.js\?ver=" + LV,
                 r"/jquery-migrate(?:\.min)?\.js"], "implies": ["jQuery"]},
    {"name": "AngularJS", "cat": "JavaScript framework",
     "scripts": [r"/angular(?:\.min)?\.js\?v(?:er)?=" + LV, r"/angular\.?js/" + LV + "/",
                 r"/angular[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", r"/angular(?:\.min)?\.js(?:[?#]|$)"],
     "html": [r"\sng-app(?:=|\s|>)", r"\sng-controller="], "excludes": ["Angular"]},
    {"name": "Angular", "cat": "JavaScript framework", "html": [r"\sng-version=\"(\d+(?:\.\d+){0,2})\""]},
    {"name": "React", "cat": "JavaScript framework",
     "scripts": [r"/react(?:\.production)?(?:\.min)?\.js", r"/react/" + LV + "/", r"/react@" + LV + "/",
                 r"/react-dom(?:\.production)?(?:\.min)?\.js"],
     "html": [r"\sdata-reactroot", r"\sdata-reactid="]},
    {"name": "Vue.js", "cat": "JavaScript framework",
     "scripts": [r"/vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js", r"/vue@" + LV + "/", r"/vue/" + LV + "/"],
     "html": [r"\sdata-v-[0-9a-f]{8}\b", r"\sdata-v-app\b"]},
    {"name": "Svelte", "cat": "JavaScript framework", "html": [r"class=\"[^\"]{0,200}\bsvelte-[a-z0-9]{5,8}\b"]},
    {"name": "Ember.js", "cat": "JavaScript framework", "html": [r"class=\"[^\"]{0,200}\bember-application\b"],
     "scripts": [r"/ember[.-]" + LV + r"(?:\.prod)?(?:\.min)?\.js"]},
    {"name": "Backbone.js", "cat": "JavaScript framework", "scripts": [r"/backbone[.-]" + LV, r"/backbone(?:\.min)?\.js"],
     "implies": ["Underscore.js\\;confidence:50"]},
    {"name": "Underscore.js", "cat": "JavaScript library", "scripts": [r"/underscore[.-]" + LV, r"/underscore(?:\.min)?\.js"]},
    {"name": "Bootstrap", "cat": "UI framework",
     "scripts": [r"/bootstrap[.-]" + LV + r"(?:\.bundle)?(?:\.min)?\.js", r"/bootstrap/" + LV + "/", r"/bootstrap@" + LV + "/",
                 r"/bootstrap(?:\.bundle)?(?:\.min)?\.js"],
     "urls": [r"/bootstrap(?:\.min)?\.css", r"/bootstrap@" + LV + "/", r"/bootstrap/" + LV + "/"]},
    {"name": "Tailwind CSS", "cat": "UI framework", "urls": [r"/tailwind(?:\.min)?\.css", r"cdn\.tailwindcss\.com"]},
    {"name": "Bulma", "cat": "UI framework", "urls": [r"/bulma(?:\.min)?\.css", r"/bulma@" + LV + "/"]},
    {"name": "Font Awesome", "cat": "Font script",
     "urls": [r"font-?awesome[./@-]" + LV, r"/font-?awesome(?:\.min)?\.css", r"kit\.fontawesome\.com",
              r"use\.fontawesome\.com"]},
    {"name": "Lodash", "cat": "JavaScript library", "scripts": [r"/lodash(?:\.min)?\.js", r"/lodash\.js/(\d+\.\d+\.\d+)/",
                                                               r"/lodash@(\d+\.\d+\.\d+)/"]},
    {"name": "Moment.js", "cat": "JavaScript library", "scripts": [r"/moment(?:\.min)?\.js", r"/moment\.js/(\d+\.\d+\.\d+)/",
                                                                  r"/moment@(\d+\.\d+\.\d+)/"]},
    {"name": "core-js", "cat": "JavaScript library", "scripts": [r"/core-js(?:-bundle)?@(\d+\.\d+\.\d+)",
                                                                r"/core-js(?:-bundle)?/(\d+\.\d+\.\d+)/"]},
    {"name": "Modernizr", "cat": "JavaScript library", "scripts": [r"modernizr[.-]?" + LV + "?"]},
    {"name": "Alpine.js", "cat": "JavaScript framework", "scripts": [r"/alpine(?:js)?(?:\.min)?\.js", r"alpinejs@(\d+\.\d+\.\d+)"],
     "html": [r"\sx-data=\"\;confidence:50"]},
    {"name": "htmx", "cat": "JavaScript library", "scripts": [r"htmx(?:\.org)?@(\d+\.\d+\.\d+)", r"/htmx(?:\.min)?\.js"],
     "html": [r"\shx-(?:get|post|boost)=\"\;confidence:50"]},
    {"name": "Polyfill.io", "cat": "JavaScript library", "scripts": [r"//(?:cdn\.)?polyfill\.io/"]},
    # --- Analytics / marketing / widgets ---
    {"name": "Google Analytics", "cat": "Analytics",
     "urls": [r"google-analytics\.com/(?:ga|analytics)\.js", r"googletagmanager\.com/gtag/js\?id=(?:G|UA)-"],
     "js": [r"\bga\(\s*['\"]create['\"]", r"gtag\(\s*['\"]config['\"],\s*['\"](?:G|UA)-"]},
    {"name": "Google Tag Manager", "cat": "Tag manager", "urls": [r"googletagmanager\.com/gtm\.js"],
     "js": [r"googletagmanager\.com/gtm\.js"], "html": [r"googletagmanager\.com/ns\.html\?id=GTM-"]},
    {"name": "Facebook Pixel", "cat": "Analytics", "urls": [r"connect\.facebook\.net/[a-zA-Z_]+/fbevents\.js"],
     "js": [r"connect\.facebook\.net/[a-zA-Z_]+/fbevents\.js", r"fbq\(\s*['\"]init['\"]"]},
    {"name": "Hotjar", "cat": "Analytics", "urls": [r"static\.hotjar\.com"], "js": [r"static\.hotjar\.com"]},
    {"name": "Microsoft Clarity", "cat": "Analytics", "urls": [r"www\.clarity\.ms/tag/"], "js": [r"clarity\.ms/tag/"]},
    {"name": "Matomo", "cat": "Analytics", "urls": [r"/matomo\.js", r"/piwik\.js"], "js": [r"_paq\.push\("]},
    {"name": "Plausible", "cat": "Analytics", "urls": [r"plausible\.io/js/"]},
    {"name": "Cloudflare Web Analytics", "cat": "Analytics", "urls": [r"static\.cloudflareinsights\.com/beacon"]},
    {"name": "Segment", "cat": "Analytics", "urls": [r"cdn\.segment\.com/analytics\.js"], "js": [r"cdn\.segment\.com/analytics\.js"]},
    {"name": "Mixpanel", "cat": "Analytics", "urls": [r"cdn\.mxpnl\.com/"], "js": [r"cdn\.mxpnl\.com/"]},
    {"name": "HubSpot", "cat": "Marketing automation", "urls": [r"js\.hs-scripts\.com", r"js\.hsforms\.net"]},
    {"name": "OneTrust", "cat": "Cookie compliance", "urls": [r"cdn\.cookielaw\.org/"]},
    {"name": "Cookiebot", "cat": "Cookie compliance", "urls": [r"consent\.cookiebot\.com/"]},
    {"name": "Google reCAPTCHA", "cat": "Security", "urls": [r"google\.com/recaptcha/", r"recaptcha\.net/recaptcha/"]},
    {"name": "hCaptcha", "cat": "Security", "urls": [r"hcaptcha\.com/1/api\.js", r"js\.hcaptcha\.com/"]},
    {"name": "Cloudflare Turnstile", "cat": "Security", "urls": [r"challenges\.cloudflare\.com/turnstile"]},
    {"name": "Stripe", "cat": "Payment processor", "urls": [r"js\.stripe\.com/"]},
    {"name": "PayPal", "cat": "Payment processor", "urls": [r"paypal\.com/sdk/js", r"paypalobjects\.com/"]},
    {"name": "Intercom", "cat": "Live chat", "urls": [r"widget\.intercom\.io", r"js\.intercomcdn\.com"]},
    {"name": "Zendesk", "cat": "Live chat", "urls": [r"static\.zdassets\.com"]},
    {"name": "Tawk.to", "cat": "Live chat", "urls": [r"embed\.tawk\.to/"], "js": [r"embed\.tawk\.to/"]},
    {"name": "Crisp", "cat": "Live chat", "urls": [r"client\.crisp\.chat/"], "js": [r"client\.crisp\.chat/"]},
    {"name": "Sentry", "cat": "Monitoring", "urls": [r"browser\.sentry-cdn\.com/(\d+\.\d+\.\d+)?", r"js\.sentry-cdn\.com"]},
    {"name": "New Relic", "cat": "Monitoring", "urls": [r"js-agent\.newrelic\.com"], "js": [r"\bNREUM\b"]},
    {"name": "Google Fonts", "cat": "Font script", "urls": [r"fonts\.googleapis\.com", r"fonts\.gstatic\.com"]},
    {"name": "Adobe Fonts", "cat": "Font script", "urls": [r"use\.typekit\.net/"]},
    # --- CDN / hosting / PaaS ---
    {"name": "Cloudflare", "cat": "CDN", "headers": {"cf-ray": r"", "server": r"^cloudflare", "cf-cache-status": r""},
     "cookies": [r"^__cf_bm$", r"^__cfruid$", r"^cf_clearance$"]},
    {"name": "Fastly", "cat": "CDN", "headers": {"x-fastly-request-id": r"", "fastly-debug-digest": r"",
                                                "x-served-by": r"^cache-[a-z0-9]+-[A-Z]{3}\b"}},
    {"name": "Amazon CloudFront", "cat": "CDN", "headers": {"x-amz-cf-id": r"", "x-amz-cf-pop": r"", "via": r"\(CloudFront\)",
                                                           "server": r"^CloudFront$"}},
    {"name": "Akamai", "cat": "CDN", "headers": {"x-akamai-transformed": r"", "server": r"^AkamaiGHost", "akamai-grn": r""}},
    {"name": "jsDelivr", "cat": "CDN", "urls": [r"cdn\.jsdelivr\.net/"]},
    {"name": "cdnjs", "cat": "CDN", "urls": [r"cdnjs\.cloudflare\.com/"]},
    {"name": "unpkg", "cat": "CDN", "urls": [r"unpkg\.com/"]},
    {"name": "Vercel", "cat": "PaaS", "headers": {"x-vercel-id": r"", "x-vercel-cache": r"", "server": r"^Vercel"}},
    {"name": "Netlify", "cat": "PaaS", "headers": {"x-nf-request-id": r"", "server": r"^Netlify"}},
    {"name": "GitHub Pages", "cat": "PaaS", "headers": {"server": r"^GitHub\.com", "x-github-request-id": r"\;confidence:50"}},
    {"name": "Heroku", "cat": "PaaS", "headers": {"via": r"\bvegur\b"}},
    {"name": "Fly.io", "cat": "PaaS", "headers": {"fly-request-id": r"", "server": r"^Fly/"}},
    {"name": "Render", "cat": "PaaS", "headers": {"rndr-id": r"", "x-render-origin-server": r""}},
    {"name": "WP Engine", "cat": "Hosting", "headers": {"x-powered-by": r"WP Engine", "wpe-backend": r""},
     "implies": ["WordPress"]},
    {"name": "Kinsta", "cat": "Hosting", "headers": {"x-kinsta-cache": r""}, "implies": ["WordPress"]},
    {"name": "Pantheon", "cat": "Hosting", "headers": {"x-pantheon-styx-hostname": r""}},
    {"name": "Acquia Cloud", "cat": "Hosting", "headers": {"x-ah-environment": r""}, "implies": ["Drupal\\;confidence:50"]},
    {"name": "Amazon S3", "cat": "Hosting", "headers": {"server": r"^AmazonS3", "x-amz-request-id": r"\;confidence:50"}},
    {"name": "Google Cloud", "cat": "Hosting", "headers": {"server": r"^(?:Google Frontend|GSE)", "x-goog-generation": r"",
                                                          "x-cloud-trace-context": r"\;confidence:50"}},
    {"name": "Microsoft Azure", "cat": "Hosting", "headers": {"x-ms-request-id": r"\;confidence:50", "x-azure-ref": r""},
     "cookies": [r"^ARRAffinity(?:SameSite)?$"]},
    {"name": "Varnish", "cat": "Cache", "headers": {"x-varnish": r"", "via": r"\bvarnish\b"}},
    # --- Security / WAF ---
    {"name": "Sucuri", "cat": "WAF", "headers": {"x-sucuri-id": r"", "server": r"Sucuri"}},
    {"name": "Imperva Incapsula", "cat": "WAF", "headers": {"x-iinfo": r"", "x-cdn": r"Incapsula|Imperva"},
     "cookies": [r"^incap_ses_", r"^visid_incap_"]},
    {"name": "F5 BIG-IP", "cat": "Load balancer", "cookies": [r"^BIGipServer"], "headers": {"server": r"BigIP|BIG-IP"}},
    # --- Databases / OS (mostly implied) ---
    {"name": "MySQL", "cat": "Database"},
    {"name": "Ruby", "cat": "Programming language"},
    {"name": "Windows Server", "cat": "Operating system"},
    {"name": "CentOS", "cat": "Operating system", "headers": {"server": r"\(CentOS\)"}},
    {"name": "Red Hat Enterprise Linux", "cat": "Operating system", "headers": {"server": r"\(Red Hat(?: Enterprise Linux)?\)"}},
    {"name": "Ubuntu", "cat": "Operating system", "headers": {"server": r"\(Ubuntu\)", "x-powered-by": r"PHP/[\d.]+-\d*ubuntu"}},
    {"name": "Debian", "cat": "Operating system", "headers": {"server": r"\(Debian\)", "x-powered-by": r"PHP/[\d.]+-\d+\+deb\d"}},
    {"name": "OpenSSL", "cat": "Library", "headers": {"server": r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)"}},
    {"name": "mod_ssl", "cat": "Web server extension", "headers": {"server": r"mod_ssl/" + V},
     "implies": ["Apache"]},
]

_SOURCE_PRIORITY = {"headers": 3, "meta": 3, "cookies": 2, "scripts": 2, "urls": 2, "js": 1, "html": 1}

_ATTR_URL = re.compile(r"""\s(?:src|href)\s*=\s*["']?([^"'\s>]{1,1000})""", re.I)
_COMPILED: list[dict] | None = None
_CONF = re.compile(r"\\;confidence:(\d{1,3})$")


def _split(pattern: str) -> tuple[str, int]:
    m = _CONF.search(pattern)
    if m:
        return pattern[:m.start()], min(100, int(m.group(1)))
    return pattern, 100


def _rx(pattern: str) -> tuple[re.Pattern[str], int, str]:
    p, conf = _split(pattern)
    return re.compile(p, re.I), conf, pattern


def _compile() -> list[dict]:
    global _COMPILED
    if _COMPILED is None:
        out = []
        for s in SIGNATURES:
            c = dict(s)
            c["headers"] = {k: _rx(v) for k, v in s.get("headers", {}).items()}
            c["meta"] = {k: _rx(v) for k, v in s.get("meta", {}).items()}
            for key in ("cookies", "html", "scripts", "urls", "js"):
                c[key] = [_rx(p) for p in s.get(key, [])]
            c["implies"] = [_split(x) for x in s.get("implies", [])]
            out.append(c)
        _COMPILED = out
    return _COMPILED


def _ver(m: re.Match) -> str | None:
    for g in m.groups():
        if g:
            return g
    return None


def cookie_names(set_cookies: list[str]) -> list[str]:
    return [c.split("=", 1)[0].strip() for c in set_cookies[:100] if "=" in c]


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def detect_technologies(headers: dict[str, str], cookies: list[str], meta: dict[str, str],
                        script_srcs: list[str], html: str, *, urls: list[str] | None = None,
                        inline_js: list[str] | None = None, min_confidence: int = 0) -> list[dict]:
    """Match signatures. headers: lower-case name -> value; cookies: cookie names; urls: resource URLs
    (script/link/img/iframe); inline_js: inline script bodies. Returns a list sorted by category, name."""
    html = (html or "")[:MAX_HTML_SCAN]
    script_srcs = [s[:1000] for s in (script_srcs or [])[:300]]
    if urls is None:      # legacy callers: take src/href attribute values from the markup (bounded regex)
        urls = [m.group(1) for _, m in zip(range(600), _ATTR_URL.finditer(html))]
    resources = list(dict.fromkeys(script_srcs + [u[:1000] for u in urls[:600]]))
    js_text = "\n".join(inline_js or [])[:MAX_INLINE_JS]
    meta = {k.lower(): v for k, v in (meta or {}).items()}
    found: dict[str, dict] = {}

    def hit(sig, source, pattern, conf, version, evidence):
        e = found.setdefault(sig["name"], {"name": sig["name"], "category": sig["cat"], "version": None,
                                           "evidence": [], "_patterns": {}, "_versions": []})
        e["_patterns"][pattern] = max(conf, e["_patterns"].get(pattern, 0))
        if version:
            e["_versions"].append((_SOURCE_PRIORITY[source], len(_vkey(version)), version))
        if len(e["evidence"]) < 3 and evidence not in e["evidence"]:
            e["evidence"].append(evidence[:200])

    for sig in _compile():
        for h, (rx, conf, raw) in sig["headers"].items():
            if h in headers:
                m = rx.search(headers[h][:2000])
                if m:
                    hit(sig, "headers", "h:" + h + raw, conf, _ver(m), f"header {h}: {headers[h][:120]}")
        for rx, conf, raw in sig["cookies"]:
            for c in cookies[:100]:
                if rx.search(c):
                    hit(sig, "cookies", "c:" + raw, conf, None, f"cookie {c}")
                    break
        for name, (rx, conf, raw) in sig["meta"].items():
            if name in meta:
                m = rx.search(meta[name][:500].strip())
                if m:
                    hit(sig, "meta", "m:" + name + raw, conf, _ver(m), f"meta {name}: {meta[name][:120]}")
        for key, items in (("scripts", script_srcs), ("urls", resources)):
            for rx, conf, raw in sig[key]:
                for src in items:
                    m = rx.search(src)
                    if m:
                        hit(sig, key, key[0] + ":" + raw, conf, _ver(m), f"{'script' if key == 'scripts' else 'url'} {src[:150]}")
                        break
        for rx, conf, raw in sig["js"]:
            m = rx.search(js_text) if js_text else None
            if m:
                hit(sig, "js", "j:" + raw, conf, _ver(m), f"inline script …{m.group(0)[:80]}…")
        for rx, conf, raw in sig["html"]:
            m = rx.search(html)
            if m:
                hit(sig, "html", "x:" + raw, conf, _ver(m), f"html …{m.group(0)[:80]}…")

    by_name = {s["name"]: s for s in _compile()}
    for e in found.values():
        e["confidence"] = min(100, sum(e["_patterns"].values()))
    # implied technologies (bounded depth); an implied technology is never more certain than its parent
    for _ in range(3):
        for e in list(found.values()):
            for imp, conf in by_name.get(e["name"], {}).get("implies", []):
                if imp not in by_name:
                    continue
                c = min(e["confidence"], conf)
                cur = found.get(imp)
                if cur is None:
                    found[imp] = {"name": imp, "category": by_name[imp]["cat"], "version": None,
                                  "evidence": [f"implied by {e['name']}"], "_patterns": {}, "_versions": [],
                                  "confidence": c, "implied": True}
                elif cur.get("implied") and c > cur["confidence"]:
                    cur["confidence"] = c
    # excludes (e.g. AngularJS markers on an Angular 2+ page)
    for e in list(found.values()):
        for ex in by_name.get(e["name"], {}).get("excludes", []):
            if ex in found and e["name"] in found:
                found.pop(e["name"] if found[ex]["confidence"] >= e["confidence"] else ex, None)
    out = []
    for e in found.values():
        if e["_versions"]:
            e["version"] = max(e["_versions"], key=lambda t: (t[0], t[1]))[2]
        e.pop("_patterns", None)
        e.pop("_versions", None)
        e["implied"] = bool(e.get("implied"))
        e["label"] = f"{e['name']} {e['version']}" if e["version"] else e["name"]
        if e["confidence"] >= min_confidence:
            out.append(e)
    return sorted(out, key=lambda e: (e["category"], e["name"]))


_VERSION_IN_HEADER = re.compile(r"[A-Za-z][\w.+-]{0,40}/\d+(?:\.\d+){0,3}|\b\d+\.\d+(?:\.\d+){0,2}\b")
DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
                      "x-runtime-version", "x-umbraco-version")


def version_disclosures(headers: dict[str, str]) -> list[tuple[str, str]]:
    out = []
    for h in DISCLOSURE_HEADERS:
        v = headers.get(h, "")
        if v and _VERSION_IN_HEADER.search(v[:300]):
            out.append((h, v[:300]))
    return out


def _resource_urls(page: dict[str, Any]) -> list[str]:
    urls = [s.get("src", "") for s in page.get("scripts", [])]
    urls += [lt.get("href", "") for lt in page.get("link_tags", [])
             if any(r in (lt.get("rel") or "").lower() for r in ("stylesheet", "preload", "modulepreload", "icon", "prefetch"))]
    urls += list(page.get("images", []))[:200] + list(page.get("iframes", []))[:100]
    return [u for u in urls if u]


@register
class TechStack(BaseModule):
    name = "tech_stack"
    label = "Technology Stack"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "CMS, frameworks, JS libraries, analytics, CDN, servers and languages with versions and confidence."
    order = 55

    def run(self):
        r = self.ctx.main_page()
        page = main_page_html(self.ctx)
        headers = {k.lower(): v for k, v in r.headers.items()}
        techs = detect_technologies(headers, cookie_names(r.cookies_raw), page["meta"],
                                    [s["src"] for s in page["scripts"]], r.text,
                                    urls=_resource_urls(page), inline_js=page.get("inline_scripts", []))
        for h, v in version_disclosures(headers):
            nice = {"server": "Server", "x-powered-by": "X-Powered-By"}.get(h, h)
            self.add(f"{nice} version disclosed" if h == "server" else f"Version disclosed in {nice} header",
                     Severity.LOW,
                     "The response reveals exact software versions, helping attackers pick known exploits "
                     "for that version.",
                     evidence=f"{nice}: {v}",
                     recommendation="Remove or genericise the header (e.g. Apache `ServerTokens Prod`, "
                                    "nginx `server_tokens off`, PHP `expose_php = Off`).",
                     references=["https://owasp.org/www-project-web-security-testing-guide/latest/"
                                 "4-Web_Application_Security_Testing/01-Information_Gathering/"
                                 "02-Fingerprint_Web_Server", "https://cwe.mitre.org/data/definitions/200.html"])
        by_cat: dict[str, list[str]] = {}
        for t in techs:
            by_cat.setdefault(t["category"], []).append(t["label"])
        return {"count": len(techs), "by_category": by_cat, "technologies": techs}
