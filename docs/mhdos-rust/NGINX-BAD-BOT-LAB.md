# Nginx Ultimate Bad Bot Blocker (nbbb) and mhdos-rs

Use this note when testing an Nginx host that includes [nginx-ultimate-bad-bot-blocker](https://github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker) (or any config that keys on **`$http_referer`** and **`$http_user_agent`**).

## Referer header (nginx vs legacy MHDDoS)

Nginx exposes the standard request header as **`$http_referer`** (RFC spelling: **`Referer`**, not `Referrer`).

Upstream **MHDDoS** raw-socket floods used the misspelled wire header `Referrer:` in `randHeadercontent`; its **requests**-based code uses the correct `Referer`. **mhdos-rs** sends **`Referer`** on L7 paths so referrer `map` rules (including nbbb’s `map $http_referer $bad_referer { ... }`) see the values you configure.

## Positive tests (expect block)

Point mhdos-rs at nbbb **generator lists** so traffic matches signatures the blocker is meant to stop. Use only on systems you own or are explicitly authorized to test.

| Upstream list (`_generator_lists/`) | mhdos-rs usage |
|-------------------------------------|----------------|
| `bad-user-agents.list` | `--useragents-file` (one UA or token per line; nbbb matching is substring-oriented). |
| `bad-referrers.list` | Hostnames only. Build a **referer prefix** file: each line should be a URL prefix such as `https://example.com/` so that after mhdos appends the percent-encoded target URL, **`$http_referer`** still contains the blocked host. Pass as `--referers-file`. |
| `fake-googlebots.list` | Same as user-agents; exercises fake-Googlebot style rules if enabled. |

Lists are maintained upstream under the project’s license (MIT); attribute the source when redistributing derived files.

## Bypass / negative tests

To check that legitimate traffic is **not** blocked, use benign user-agents and referers (opposite of the bad lists), not the nbbb bad corpora.

## Fetching lists without vendoring the repo

From the repo root:

```bash
./scripts/fetch-nbbb-mhdos-lists.sh ./lab-lists
```

Then run mhdos-rs with `--useragents-file ./lab-lists/mhdos-bad-user-agents.txt` and `--referers-file ./lab-lists/mhdos-bad-referer-prefixes.txt` (see script output filenames).

## Interpreting results

- Many nbbb rules return **444** or **403** when a match fires; mhdos-rs status histograms and logs reflect that.
- User-agent–only rules still apply if you use the bad-UA file even when referer rules are unchanged.
