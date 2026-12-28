# Price-feed test fixtures

Every file is `{"_note", "source", "checked", "response"}`. `response` copies the **shape** of the provider response
documented at `source` (checked 2026-12-28; the sandbox could not fetch the pages directly, so shapes follow the
documented field names as summarized by search results and the providers' published examples). **All values are
synthetic**: they are not real market data, and must never be served to users. No credentials are present.
