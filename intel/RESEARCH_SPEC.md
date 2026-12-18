# Research spec for history agents (read fully before starting)

You add records to a graded evidence register about U.S. presidential administrations, both parties, since 1776. Output is JSON, not prose.

## Output file

Write exactly one JSON file at the path your task gives you:

```json
{"items": [ ... ], "links": [ ... ]}
```

### Item

```json
{"id":"teapotdome","area":"gilded","level":"executive","title":"Teapot Dome bribery","grade":"g1","date":"1921–1929","year":1922,
 "president":"Warren G. Harding","party":"Republican",
 "finding":"2–4 plain sentences: what happened, who, amounts, outcome. Neutral wording.",
 "response":"What the subject or administration said, or 'None found.'",
 "sources":[{"name":"Senate.gov","url":"https://..."}]}
```

- `id`: short, lowercase letters and digits only, unique, not one of the existing ids listed in your task.
- `area` (era): `founding` (1776–1828), `antebellum` (1829–1860), `civilwar` (1861–1877), `gilded` (1878–1932), `newdeal` (1933–1960), `watergate` (1961–1980), `modern` (1981–2000), `recent` (2001–2016), `trump1` (2017–2021), `biden` (2021–2025).
- `level`: `president` (the president personally or the White House), `executive` (officials and agencies), `congress`, `state` (governors, legislators, mayors, machines), `courts`, or `business` (companies and executives).
- `state`: two-letter state code when `level` is `state` (else omit).
- `party`: Federalist, Democratic-Republican, Democratic, Whig, Republican, Independent, None, or "Both" for laws/rulings.
- `grade`, one of:
  - `g1` criminal conviction or guilty plea (of the official or associate named in the title)
  - `g2` court or official body (GAO, Senate censure, court) ruled against them or found the act unlawful
  - `g3` charged, then dropped or acquitted
  - `g4` documented conflict or misconduct, legality disputed or never adjudicated
  - `g5` allegation or investigation without finding
  - `g6` claim rated false by fact-checkers or contradicted by the official record
  - `dt` documented data or harm (deaths, numbers) where legality is not the question
  - `wn` administration won in court
  - `nf` investigated, no charge or finding
  - `im` impeachment (say the House vote and Senate outcome in the finding)
  - `ac` documented accomplishment or reform (positive record)
  - `lw` law, constitutional provision or court ruling that later eras depend on
- `sources`: 1–3 https sources, prefer primary or authoritative (senate.gov, house.gov history, archives.gov, loc.gov, supreme.justia.com, oyez.org, millercenter.org, britannica.com, encyclopedias, major outlets, academic). Never invent a URL; only use URLs you saw in search results.

### Link

```json
{"from":"watergate","to":"igact","type":"s","why":"One sentence: why A connects to B."}
```

- `type`: `m` proven money flow, `s` documented sequence (the record shows A led to B, e.g. a scandal prompted a law, a law was used later), `t` timing or shared actors only, `a` alleged causation.
- `from` / `to` may be your ids or the existing ids listed in your task (the 2025–2026 Trump record). Linking your eras to the existing record is the point: show how laws and precedents from your era are used or tested today.

## Standards

- Same evidence standard for every party. Do not balance artificially; record what the evidence shows.
- Include accomplishments (`ac`) and the laws that grew out of scandals (`lw`), not only misconduct.
- Separate convictions of officials from the president personally; title says who.
- Presence in a document or association is not wrongdoing. No conspiracy theories. Add opposing views in `response`.
- Aim for 40–55 items and 35–60 links. Validate the JSON parses before finishing (`python3 -c "import json;json.load(open(PATH))"`).
- **Save as you go.** Write the file after every 10 items (valid JSON each time), so an interruption never loses work. If the file already exists when you start, load it and continue from it rather than starting over.
- Return a short summary (under 150 words): counts, notable items, gaps. Do not return the JSON in your reply.

## Proven conspiracies and cover-ups (added 2026-12-16)
If an item is a secret plan or cover-up by officials or companies that was later CONFIRMED by an official record, add `"tag": "proven_conspiracy"`. Official records include congressional investigations (Church, Pike, Rockefeller Commission, Kerry), declassified documents, inspector-general reports, court verdicts or pleas, and a company's own internal documents produced in litigation. In the finding, say which record confirmed it.
Never tag or include theories that no official record confirmed. If a claim is partly confirmed, describe only the confirmed part, and say what remains unproven.

## File sections (added 2026-12-16)
Optional item field "collection": one of jfk, watergate, agencies, sept11, epstein, moon, ufo, area51. The main map's Files menu filters on it.

## Broken promises (added 2026-12-18)
Grade "bp" = Broken promise (documented). Use with "collection":"promises". An item needs (1) the promise itself, quoted or closely paraphrased, with the date and a source that records it, and (2) a record showing it was not kept (official action, data, a vote, or a fact-checker's "Promise Broken" rating). In the response field give the official's stated reason or defence. Distinguish a promise broken by the official's own choice from one blocked by Congress, courts or events: if blocked, say so in the finding. Apply the same standard to every party. A broken promise is not a crime; never imply one.

## New levels (added 2026-12-18)
level "legislature" = state legislators and state legislatures (lane "State legislatures"). level "police" = police departments, sheriffs, state police and individual officers (lane "Police"). A court ruling that a state law or map violated constitutional rights is graded g2 and filed under the legislature that passed it. Police items: convictions g1, DOJ pattern-or-practice findings or court rulings g2, charged then acquitted/dropped g3, settlements or documented harm dt, no charge nf. Never name victims who were minors; naming adult victims of widely reported police killings is fine when major news names them.

level "prisons" = federal and state prisons, local jails, private prison companies and their staff (lane "Prisons and jails"). Sheriffs go under "police" for policing and under "prisons" when the item is about running a jail.

level "justice" = judges (federal and state) and prosecutors (U.S. attorneys, district attorneys, state attorneys general acting as prosecutors) for misconduct or corruption (lane "Judges and prosecutors"). Court rulings themselves stay under "courts". For a judge, party = party of the appointing president or governor, or of the judge if elected on a party ballot; for an elected prosecutor, their party.

Optional field "theme": "civilrights" marks civil-rights-era items (1940s–1970s abuses and the responses). Unlike "collection" it does not move the item to another row; the Find panel's Topic menu filters on it.
