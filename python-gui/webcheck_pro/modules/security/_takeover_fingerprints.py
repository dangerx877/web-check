"""Subdomain-takeover service fingerprints (data only).

Sources and licences
--------------------
* can-i-take-over-xyz by EdOverflow and contributors,
  https://github.com/EdOverflow/can-i-take-over-xyz (``fingerprints.json``), licensed CC BY 4.0
  (https://creativecommons.org/licenses/by/4.0/). Used for the per-service status
  ("vulnerable" / "edge" / "not_vulnerable"), many body fingerprints, CNAME suffixes and the
  NXDOMAIN conditions. Changes: re-structured as Python data, merged with the nuclei matchers below,
  services without a reliable CNAME suffix left out.
* ProjectDiscovery nuclei-templates, ``http/takeovers/*.yaml`` and ``dns/*-takeover*.yaml``,
  https://github.com/projectdiscovery/nuclei-templates, MIT licence (Copyright (c) 2025 ProjectDiscovery, Inc.).
  Used for the stricter matcher conditions (AND-ed words, HTTP status, negative words, Location header,
  the Elastic Beanstalk region rule and the Azure suffix list).
* Microsoft Learn, "Prevent dangling DNS entries and avoid subdomain takeover"
  (https://learn.microsoft.com/azure/security/fundamentals/subdomain-takeover): Azure suffixes.

CNAME suffixes that neither source lists come from the providers' own custom-domain documentation
(e.g. ``herokudns.com``, ``netlify.app``, ``wixdns.net``); they are only used to *recognise* the provider.

Fields
------
service        provider name
status         "vulnerable" | "edge" | "not_vulnerable" (can-i-take-over-xyz status)
cname          CNAME suffixes, matched on a DNS label boundary (``x.github.io`` matches ``github.io``)
nx             True: NXDOMAIN of the CNAME target alone proves the name can be claimed
body_any       at least one of these substrings must be in the HTTP body
body_all       all of these substrings must be in the HTTP body
body_none      none of these substrings may be in the HTTP body
body_exact     the stripped body must equal this text
location_any   the Location response header must contain one of these
content_type   the Content-Type response header must contain this
http_status    the HTTP status must be this value
"""

from __future__ import annotations

from typing import Any

VULNERABLE, EDGE, NOT_VULNERABLE = "vulnerable", "edge", "not_vulnerable"

FINGERPRINTS: list[dict[str, Any]] = [
    # ------------------------------------------------------------------ vulnerable, NXDOMAIN based --
    {"service": "AWS Elastic Beanstalk", "status": VULNERABLE, "cname": ["elasticbeanstalk.com"], "nx": True,
     # nuclei elasticbeanstalk-takeover: only region-qualified names (<prefix>.<region>.elasticbeanstalk.com)
     # can be re-registered.
     "eb_region_required": True},
    {"service": "Microsoft Azure", "status": VULNERABLE, "nx": True,
     "cname": ["cloudapp.net", "cloudapp.azure.com", "azurewebsites.net", "blob.core.windows.net",
               "web.core.windows.net", "azure-api.net", "azurehdinsight.net", "azureedge.net",
               "azurecontainer.io", "azurecr.io", "azurefd.net", "azure-mobile.net",
               "azuredatalakestore.net", "database.windows.net", "redis.cache.windows.net",
               "search.windows.net", "servicebus.windows.net", "trafficmanager.net", "visualstudio.com"]},
    {"service": "Discourse", "status": VULNERABLE, "cname": ["trydiscourse.com"], "nx": True},
    # ------------------------------------------------------------------ vulnerable, HTTP based --
    {"service": "AWS S3", "status": VULNERABLE, "s3": True, "cname": [],
     "body_all": ["NoSuchBucket", "The specified bucket does not exist"], "http_status": 404},
    {"service": "Agile CRM", "status": VULNERABLE, "cname": ["agilecrm.com"],
     "body_any": ["Sorry, this page is no longer available."]},
    {"service": "Airee.ru", "status": VULNERABLE, "cname": ["airee.ru"],
     "body_any": ["Ошибка 402. Сервис Айри.рф не оплачен"]},
    {"service": "Anima", "status": VULNERABLE, "cname": ["animaapp.io"],
     "body_any": ["If this is your website and you've just created it, try refreshing in a minute"]},
    {"service": "Bitbucket", "status": VULNERABLE, "cname": ["bitbucket.io"],
     "body_any": ["Repository not found"], "content_type": "text/plain"},
    {"service": "Gemfury", "status": VULNERABLE, "cname": ["furyns.com"],
     "location_any": ["gemfury.com/404"]},
    {"service": "Ghost", "status": VULNERABLE, "cname": ["ghost.io"],
     "body_any": ["Site unavailable.", "Failed to resolve DNS path for this host"]},
    {"service": "Ghost", "status": VULNERABLE, "cname": ["ghost.io"],
     "location_any": ["error.ghost.org", "offline.ghost.org"], "http_status": 302},
    {"service": "HatenaBlog", "status": VULNERABLE, "cname": ["hatenablog.com"],
     "body_any": ["404 Blog is not found"]},
    {"service": "Help Juice", "status": VULNERABLE, "cname": ["helpjuice.com"],
     "body_any": ["We could not find what you're looking for."]},
    {"service": "Help Scout", "status": VULNERABLE, "cname": ["helpscoutdocs.com"],
     "body_any": ["No settings were found for this company:"]},
    {"service": "Helprace", "status": VULNERABLE, "cname": ["helprace.com"],
     "body_any": ["Alias not configured!", "Admin of this Helprace account needs to set up domain alias"]},
    {"service": "JetBrains YouTrack", "status": VULNERABLE, "cname": ["youtrack.cloud"],
     "body_any": ["is not a registered InCloud YouTrack"]},
    {"service": "LaunchRock", "status": VULNERABLE, "cname": ["launchrock.com"],
     "body_any": ["It looks like you may have taken a wrong turn somewhere. Don't worry...it happens to all of us."]},
    {"service": "Ngrok", "status": VULNERABLE, "cname": ["ngrok.io"], "body_any": ["ngrok.io not found"]},
    {"service": "Pantheon", "status": VULNERABLE, "cname": ["pantheonsite.io"],
     "body_any": ["404 error unknown site!", "The gods are wise, but do not know of the site which you seek."]},
    {"service": "Pingdom", "status": VULNERABLE, "cname": ["stats.pingdom.com"],
     "body_any": ["Sorry, couldn't find the status page", "Public Report Not Activated",
                  "This public report page has not been activated by the user"]},
    {"service": "Readme.io", "status": VULNERABLE, "cname": ["readme.io"],
     "body_any": ["Project doesnt exist... yet!",
                  "The creators of this project are still working on making everything perfect!"]},
    {"service": "Read the Docs", "status": VULNERABLE, "cname": ["readthedocs.io"],
     "body_any": ["unknown to Read the Docs"]},
    {"service": "Strikingly", "status": VULNERABLE, "cname": ["s.strikinglydns.com"],
     "body_all": ["But if you're looking to build your own website", "you've come to the right place."]},
    {"service": "Surge.sh", "status": VULNERABLE, "cname": ["surge.sh"],
     "body_any": ["project not found"], "http_status": 404},
    {"service": "SurveySparrow", "status": VULNERABLE, "cname": ["surveysparrow.com"],
     "body_all": ["Account not found.", "SurveySparrow"]},
    {"service": "Uberflip", "status": VULNERABLE, "cname": ["read.uberflip.com"],
     "body_any": ["The URL you've accessed does not provide a hub."]},
    {"service": "UptimeRobot", "status": VULNERABLE, "cname": ["stats.uptimerobot.com"],
     "body_exact": "page not found", "http_status": 404},
    {"service": "WordPress.com", "status": VULNERABLE, "cname": ["wordpress.com"],
     "body_all": ["Do you want to register", ".wordpress.com</em> doesn&#8217;t&nbsp;exist"],
     "body_none": ["cannot be registered"]},
    {"service": "Worksites", "status": VULNERABLE, "cname": ["worksites.net"],
     "body_all": ["Company Not Found", "worksites.net"], "http_status": 404},
    # ------------------------------------------------------------------ edge cases --
    {"service": "GitHub Pages", "status": EDGE, "cname": ["github.io"],
     "body_any": ["There isn't a GitHub Pages site here.",
                  "For root URLs (like http://example.com/) you must provide an index.html file",
                  "The site configured at this address does not contain the requested file."]},
    {"service": "Heroku", "status": EDGE, "cname": ["herokuapp.com", "herokudns.com", "herokussl.com"],
     "body_any": ["No such app"]},
    {"service": "Shopify", "status": EDGE, "cname": ["myshopify.com"],
     "body_any": ["Sorry, this shop is currently unavailable."]},
    {"service": "Tumblr", "status": EDGE, "cname": ["domains.tumblr.com"],
     "body_any": ["Whatever you were looking for doesn't currently exist at this address"]},
    {"service": "Netlify", "status": EDGE, "cname": ["netlify.app", "netlify.com"],
     "body_any": ["Not Found - Request ID:"]},
    {"service": "Vercel", "status": EDGE, "cname": ["vercel-dns.com", "vercel.app"],
     "body_any": ["DEPLOYMENT_NOT_FOUND"]},
    {"service": "Webflow", "status": EDGE, "cname": ["proxy-ssl.webflow.com", "proxy.webflow.com"],
     "body_any": ["The page you are looking for doesn't exist or has been moved."]},
    {"service": "Wix", "status": EDGE, "cname": ["wixdns.net"],
     "body_any": ["ConnectYourDomain Error | Wix.com",
                  "Looks Like This Domain Isn't Connected To A Website Yet!"]},
    {"service": "Tilda", "status": EDGE, "cname": ["tilda.ws"],
     "body_any": ["Please go to the site settings and put the domain name in the Domain tab."],
     "body_none": ["<title>Please renew your subscription</title>"]},
    {"service": "Intercom", "status": EDGE, "cname": ["custom.intercom.help"],
     "body_any": ["This page is reserved for artistic dogs."]},
    {"service": "Mashery", "status": EDGE, "cname": ["mashery.com"], "body_any": ["Unrecognized domain <strong>"]},
    # ------------------------------------------------------------------ not vulnerable --
    # Recognised so that their generic error pages are NOT reported as takeovers; an NXDOMAIN CNAME
    # target is still reported as a (low) dangling record.
    {"service": "AWS Elastic Load Balancing", "status": NOT_VULNERABLE, "cname": ["elb.amazonaws.com"]},
    {"service": "AWS CloudFront", "status": NOT_VULNERABLE, "cname": ["cloudfront.net"]},
    {"service": "Akamai", "status": NOT_VULNERABLE,
     "cname": ["edgekey.net", "edgesuite.net", "akamaiedge.net", "akamaized.net"]},
    {"service": "Fastly", "status": NOT_VULNERABLE, "cname": ["fastly.net", "fastlylb.net"]},
    {"service": "Google Cloud Storage", "status": NOT_VULNERABLE, "cname": ["c.storage.googleapis.com"]},
    {"service": "Google Sites", "status": NOT_VULNERABLE, "cname": ["ghs.googlehosted.com"]},
    {"service": "Firebase", "status": NOT_VULNERABLE, "cname": ["firebaseapp.com", "web.app"]},
    {"service": "GitLab Pages", "status": NOT_VULNERABLE, "cname": ["gitlab.io"]},
    {"service": "Kinsta", "status": NOT_VULNERABLE, "cname": ["kinsta.cloud"]},
    {"service": "Squarespace", "status": NOT_VULNERABLE, "cname": ["squarespace.com"]},
    {"service": "HubSpot", "status": NOT_VULNERABLE, "cname": ["hubspot.net", "hs-sites.com"]},
    {"service": "SendGrid", "status": NOT_VULNERABLE, "cname": ["sendgrid.net"]},
    {"service": "Atlassian Statuspage", "status": NOT_VULNERABLE, "cname": ["stspg-customer.com"]},
    {"service": "WP Engine", "status": NOT_VULNERABLE, "cname": ["wpengine.com"]},
    {"service": "KeyCDN", "status": NOT_VULNERABLE, "cname": ["kxcdn.com"]},
    {"service": "Fly.io", "status": NOT_VULNERABLE, "cname": ["fly.dev"]},
    {"service": "Instapage", "status": NOT_VULNERABLE, "cname": ["pageserve.co"]},
    {"service": "UserVoice", "status": NOT_VULNERABLE, "cname": ["uservoice.com"]},
    {"service": "Freshdesk", "status": NOT_VULNERABLE, "cname": ["freshdesk.com"]},
    {"service": "Acquia", "status": NOT_VULNERABLE, "cname": ["acquia-sites.com"]},
    {"service": "Feedpress", "status": NOT_VULNERABLE, "cname": ["redirect.feedpress.me"]},
    {"service": "Zendesk", "status": NOT_VULNERABLE, "cname": ["zendesk.com"]},
    {"service": "Unbounce", "status": NOT_VULNERABLE, "cname": ["unbouncepages.com"]},
]

STATUS_LABEL = {VULNERABLE: "vulnerable", EDGE: "edge case", NOT_VULNERABLE: "not vulnerable"}
