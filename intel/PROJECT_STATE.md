# Investigative evidence register: project state

Last checkpoint: 2026-12-10. Read this file to resume work without rereading the whole project.

## What exists and works

| Part | Path | Status |
|---|---|---|
| Deep-dive report (≈9,200 words, graded, 53 connections) | `reports/Trump corruption and abuse of power.md` | Done, as of 2026-12-06 |
| Research notes from six research areas | `research_notes/Trump corruption and abuse of power/` | Done |
| Interactive connection map (83 items, 64 links, 7 threads) | `trump-record-map/index.html`, published as a private claude.ai artifact | Done; tested in headless Chromium at desktop and phone widths, no script errors |
| Evidence register: the map's data as JSON, the single source of truth going forward | `intel/data/evidence_register.json` | Done |
| Automation, standard library only, no AI or paid APIs | `intel/bots/intel.py` | `validate`, `metrics`, `links`, `export`, `path` all run |
| Exports | `intel/data/exports/` (items.csv, links.csv, graph.graphml) | Generated |

## Rules every new record follows

- Every item carries one grade: conviction, court/GAO ruling against, charged then dropped, documented conflict, allegation, rated false, data, administration won, or no charge/finding.
- Every link carries one type: proven money flow, documented sequence, timing or shared actors only, or alleged causation, plus a sentence saying why.
- Every item has at least one https source and a recorded response from the subject where one was found.
- A route between two items is a chain of documented links, never proof of wrongdoing. Presence in a document, photo or flight log is not evidence of a crime.

## How to resume

```
cd intel
python3 bots/intel.py validate     # must print OK before any publish
python3 bots/intel.py metrics      # coverage counts -> data/metrics.json
python3 bots/intel.py export       # CSV and GraphML
python3 bots/intel.py path wlf czpardon
```

Then take the next task from `RESEARCH_QUEUE.json`, add items and links to the register, rerun `validate`, and regenerate the map from the register.

## Known limitations

- **Source checking is blocked here.** This environment's network policy refuses most news and court sites (all 108 source URLs failed through the proxy on 2026-12-10). `links` caches results and should be rerun from a machine that can reach them. Failures here mean "unreachable from this environment", not "dead link".
- **Many 2026 facts rest on search summaries**, not full articles; the report flags conflicting figures (WSJ dismissal with or without prejudice, birthright vote count, GAO violation count).
- **Status unknown as of 2026-12-06:** Supreme Court action on the $83.3M Carroll petition, the Fourth Circuit's Comey–James ruling, Trump's decision on Epstein Transparency Act II, New York appeals.
- **The map page still holds its own copy of the data.** Generating the page from the register is the next engineering step, so the two cannot drift.
- **Scope.** The register covers one subject (Donald Trump's record through 2026-12-06). The wider directive (all of history, both parties, global corporations and institutions) is far beyond what one session can research to this evidence standard; it is queued as separate workstreams, not claimed as done.

## Status 2026-12-10 (round 2 merged)
- Register: 483 items, 559 links. All nine staging files merged (p, c, n, w, h, g, f, b).
- Coverage gaps (shared web-search limit cut agents short), queued for the next round:
  - 1776–1860: pardon and spending clauses, Amistad. hmexwar and hgardiner rely on unchecked facts (Ashmun vote, 1854 conviction).
  - 1861–1932: Smoot-Hawley, Trading with the Enemy Act, Budget Act/GAO, Chinese Exclusion, Plessy.
  - 1933–1960: Hoover's FBI, HUAC, Pendergast/Leche, Andrew May, J. Parnell Thomas.
  - 1961–1980: Privacy Act, FOIA 1974, Presidential Records Act, Lance, Billy Carter, Civil Rights and Voting Rights Acts, Medicare.
  - Party money: Thurmond 1994, Hatch Act, Allen v. Milligan, 2025 Texas/California maps.
  - Industries: tech, private prisons, farm subsidies, AT&T breakup.
- Agent lesson: parallel agents must not share helper scripts in the scratchpad (one overwrote another's add.py).

## Round 3 (done 2026-12-10, superseded note below)
Seven agents were started on 2026-12-10 and stopped by the account usage limit before saving anything. To rerun them, use the same staging files and id prefixes:
- trump_before_office (t): Trump 1973–2016
- states_ne_mw (sn) and states_s_w (sw): state corruption
- presidents_1981_2025 (y)
- congress_1981_2026 (x)
- gaps_1776_1980 (k)
- industries_money_2 (z)

Each agent gets a cap of 25 web searches and its own scratch folder. The id and title list is in data/existing_ids.txt and data/existing_titles.txt.

## Status after round 3
- Register: 702 items, 850 links. All seven round-3 files merged (t, sn, sw, y, x, k, z).
- Main page: trump-record-map/index.html is the all-eras map. It traces connections 1–3 steps and has a wrongdoing-only filter. The Trump 2025–26 network map is trump-2025.html.
- Items with weak sourcing, from agent reports:
  - Blanton 1981, Oklahoma reforms, Kim/Cooley/Ballance: single source or from memory.
  - May's 1952 pardon: no source.
  - 2004 Trump bankruptcy figures: not fully checked.
- Still missing: Greitens, Paul Powell, Bruno, pre-1900 Northeast; al-Awlaki, Katrina, the Interior royalty scandal; Sarbanes-Oxley; GENIUS Act.

## Status after round 4 (rosters, courts, foreign, Epstein)
- Register: 954 items, 1,123 links. Merged files: se, ha, hm, sc, fo, ep.
- Congress row: 339 items, 223 of them misconduct.
- sekelly was refiled: it is an administration action blocked by a court (g2, executive), not misconduct by Kelly.
- Blocked hosts: senate.gov, history.house.gov, ethics.house.gov and wikipedia.org did not resolve, so the official discipline lists were not read in full. Roster items come from search results.
- Gaps:
  - Congress: D'Amato 1991, Kellogg, Fossella, McDade, Boner, Driggs.
  - Foreign: Firtash, Derkach, Wynn FARA.
  - Epstein: Brunel, Barak, MCC guards.
  - Judges: Judicial Conduct Act 1980, Pickering.
- Unsourced or single-source items: Snow, Harris, Lukens and Tucker, the McLaurin quote, May's 1952 pardon.

## Next up (planned for next week): all 50 states
States with no items: CO DE ID IN IA KS ME MT NE NV NH NC ND OR SD VT WA WY. Pre-1900 coverage is thin.
Plan: five regional agents, about 10 states each, ids prefixed s1–s5.
Each agent covers:
- every governor impeached, removed, indicted or convicted;
- every legislative leader (speaker or senate president) convicted or forced out;
- convicted mayors of major cities;
- one or two defining scandals per state;
- city machines and the buying of state legislatures before 1913.
Each agent gets a cap of 25–30 searches and its own scratch folder. Before merging, run the dedupe script; it is in this session's scratchpad, so recreate it if that is gone.
- Also next week: an Elon Musk/DOGE agent (prefix mu). Topics:
  - 2024 America PAC spending and the $1M voter giveaway suit;
  - DOGE's legal status and the court rulings against it;
  - SpaceX, Starlink and Tesla federal contracts versus the agencies he cut (SEC, NLRB, FAA, NHTSA);
  - the 2018 SEC settlement and the 2025 SEC suit;
  - the 2025 split with Trump.
  Link to the existing usaid item.

## Round 5 (partial, stopped by the usage limit on 2026-12-10)
Merged so far: trump_circle (18 items), jfk_lbj (8), corp_finance_health (18), corp_industry (16).
To resume, rerun these agents with the same files; each loads its file and continues:
- musk (mu): saved nothing
- tech_network (tn): saved nothing
- trump_circle (tc)
- jfk_lbj (jl)
- corp_finance_health (cf)
- corp_industry (ci)

New request: government contracting corruption and related businesses (prefix gc). Topics:
- revolving door and contractor fraud;
- the False Claims Act's biggest recoveries;
- no-bid and emergency contracts: Iraq, Katrina, COVID PPE, the 2025 detention and wall contracts;
- earmarks and Duke Cunningham–style bribery;
- the GSA and Pentagon procurement scandals: Ill Wind and Fat Leonard, both of which exist, so link to them.
Also pending: the 50 states (5 agents).

## Round 6 (stopped by the weekly usage limit, which resets 2026-12-16 11am UTC)
- Merged: trump_circle_2 (8 items), jfk_lbj_2 (15), corp_finance_health_2 (8). Register: 1,045 items, 1,240 links.
- Saved nothing; rerun these unchanged when the limit resets:
  - musk (mu)
  - tech_network (tn)
  - corp_industry_2 (ci)
  - gov_contracting (gc)
  - states_r1–r5 (s1–s5): the 50 states, each case tied to the federal government
- To save usage, run them in two waves of 4–6 agents.

## Status after round 7 (2026-12-10): all planned research merged
- Register: 1,240 items, 1,522 links. All 50 states now have items.
- Merged files:
  - musk (30)
  - tech_network (25)
  - corp_industry_2 (20)
  - gov_contracting (25)
  - states_r1–r5: 18, 20, 20, 16 and 21 items
- Weak spots, from agent reports:
  - States: the Midwest set leans Republican (16 R to 4 D); Duvall and Waltz details are from memory. UT, AZ, AK, WV, SC, WI, MN, PA, RI and NJ got no new items.
  - Musk: the FAA/Starlink and NHTSA details are unsourced, and the Supreme Court FOIA order is from memory.
  - Gov. contracting: no deportation-flight items.
- Remaining ideas: the gaps above, a link checker run from a network that allows news and court hosts, and source verification for single-source items.

## Round: proven conspiracies (2026-12-16)
- Merged: jfk_files, proven_corp, sept11, area51, big_business, coups, epstein_moon, proven_gov, early_republic, ufo, pres_illegal, ties (160 links only).
- Register: 1,543 items, 2,162 links; 93 tagged proven_conspiracy. Published as artifact version 1797441687-d227 with the "Proven conspiracies" filter.
- Gaps: Kosovo, signing statements, TikTok; Patriot Act/DHS items; Operation Northwoods (sourced in proven_gov, skipped in coups); Laos; Hamilton–Reynolds.
- Weak sourcing: Safe Burglary (catalog-only sources); ITT perjury dismissal; Apollo-hoax rebuttal points lack dedicated sources.
- Rule: proven_conspiracy only when an official record confirms it; moon-landing hoax graded g6; no investigation confirmed alien craft.
