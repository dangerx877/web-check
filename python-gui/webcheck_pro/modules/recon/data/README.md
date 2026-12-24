# Bundled data

| File | Source | Licence |
|---|---|---|
| `rdap_dns.json` | IANA RDAP bootstrap registry for domain names (RFC 9224), https://data.iana.org/rdap/dns.json | CC0 1.0 public-domain dedication by IANA and the IETF (https://www.iana.org/help/licensing-terms, 10 Nov 2021). No attribution required. |

Refresh before a release: `python -m webcheck_pro.modules.recon._rdap_bootstrap --update` (validates the file
before replacing the snapshot; see the module docstring).
