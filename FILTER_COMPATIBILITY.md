# Filter compatibility

How to measure what ublproxy does with each entry of a filter list, and how to spot regressions. This covers issue #51 A1–A3 (see RULE-08, REL-03, FLT-02). The census only measures. It does not change filtering.

## What is measured

The census shares the loader’s conditional preprocessing. After `scanSource` handles directives, the census identifies comments and headers and passes active rule candidates to `AddLine` on an empty rule set. The line is then classified by where it ended up. If nothing was stored, the reason comes from the predicates the loader and selector validator already use (`internal/blocklist/compat_census_test.go`). All measurement code is in `_test.go` files, so the census adds no runtime API.

| Status | Meaning |
| --- | --- |
| accepted | The loader keeps the entry without a known unsupported action. |
| ignored | No effect, intentionally: comments, headers, blank lines, `!#if` directives, lines in inactive conditional sections, local hosts entries. |
| unsupported | Syntax that other blockers apply and ublproxy recognises but does not apply. |
| malformed | Cannot be parsed as the syntax it resembles. |

Each status is broken down into kinds, such as `accepted/network-exception`, `unsupported/procedural-cosmetic` and `malformed/selector`. The corpus golden file lists every kind with an example. Some kinds to note:

- `accepted/network-exception-broadened`: an exception with an option ublproxy can't evaluate is kept and applies as if the option were absent. That only means blocking less.
- `accepted/removeparam-exception` counts exceptions to query removal separately from ordinary network exceptions.
- `unsupported/generic-scriptlet-exception` identifies a generic scriptlet exception dropped as a comment. A parseable name still counts in the scriptlet inventory.
- `unsupported/popup`: `$popup`-only rules are stored, but no proxied request is a popup.
- `unsupported/options-only`: options without a URL pattern still require an explicit wildcard unless the action is `$removeparam`.
- `unsupported/scriptlet-unknown`, `scriptlet-exception-unknown`, `scriptlet-arguments`: the scriptlet is parsed but injects nothing. The census lists every unimplemented name with counts of rules and exceptions. An alias pointing at a missing implementation is shown as `rc -> remove-class`.
- `unsupported/scriptlet-exception-all`: `example.com#@#+js()` is dropped.
- `ignored/inactive-conditional`: lines inside a false `!#if` branch. The tokens are in `preparseTokens`.

## Running

Use a Go 1.27 toolchain. If mise is untrusted, call the installed `go` binary directly.

```sh
# Versioned offline corpus (always runs)
go test ./internal/blocklist -run 'TestClassifyEntry|TestCensus|TestCompatCorpus'

# Pinned real-list snapshots: checks sha256 against the manifest, then compares with golden files
UBLPROXY_COMPAT_SNAPSHOTS=$PWD/tmp/compat-snapshots go test ./internal/blocklist -count=1 -run TestCompatSnapshots -v

# Any local lists, unpinned: files or directories of *.txt, separated by ':'
UBLPROXY_COMPAT_AUDIT=$PWD/tmp/lists:$PWD/tmp/other.txt \
UBLPROXY_COMPAT_REPORT=$PWD/tmp/compat-report.txt \
  go test ./internal/blocklist -count=1 -run TestCompatAudit -v
```

The audit logs a census for each file. The optional report also lists ignored, unsupported and malformed entries except blanks and comments, with `file:line`, its status, kind and reason. Pass absolute paths, because `go test` runs in the package directory. Keep snapshots and reports in `tmp/`.

## Versioned inputs

- `internal/blocklist/testdata/compat/corpus.txt` is a hand-written corpus, not copied from any list, that covers every kind and nested conditional sections. Bump its `! Version:` line whenever entries change. `corpus.golden` holds the expected classification for each line, followed by the census.
- `internal/blocklist/testdata/compat/snapshots.txt` is the manifest of pinned public lists: name, sha256, retrieval date and URL. The list bodies are not committed. `snapshots/<name>.golden` holds the expected census for each pinned list.
- `.gitattributes` keeps these files LF-only. The golden comparison also accepts CRLF checkouts.

## Refresh procedure

1. Download each list named in the manifest to `tmp/compat-snapshots/<name>.txt`:
   ```sh
   mkdir -p tmp/compat-snapshots
   while read -r name _ _ url; do case $name in \#*) continue;; esac
     curl -fsSL "$url" -o "tmp/compat-snapshots/$name.txt"; done < internal/blocklist/testdata/compat/snapshots.txt
   ```
2. Update the retrieval dates in `snapshots.txt`.
3. Run `UBLPROXY_COMPAT_SNAPSHOTS=$PWD/tmp/compat-snapshots go test ./internal/blocklist -count=1 -run TestCompatSnapshots -update-compat`. This rewrites the sha256 values and the golden files.
4. Review `git diff`. A refresh changes only the snapshot files. If a change to parsing or scriptlets alters `corpus.golden`, rerun with `-update-compat` and explain the change in the commit.

To add a list, append a line with `-` as its sha256 and run step 3.

## Results at the pinned snapshots (2026-12-30)

| List | Lines | Accepted | Ignored | Unsupported | Malformed |
| --- | ---: | ---: | ---: | ---: | ---: |
| EasyList | 87,341 | 83,984 | 284 | 3,073 | 0 |
| EasyPrivacy | 57,726 | 57,207 | 515 | 4 | 0 |
| EasyList Cookie | 29,254 | 25,659 | 943 | 2,652 | 0 |

- EasyList: 2,714 `$popup` rules, 301 extended cosmetic rules (`#?#`, `#$#`), 45 `selector { css }` rules and 7 options-only rules.
- EasyList Cookie: 2,426 calls to unimplemented scriptlets. These are `set-cookie` (1,961), `set-local-storage-item` (418), `set-session-storage-item` (24), `rc` (12, which is aliased to the missing `remove-class`), `set-cookie-reload`, `remove-class`, `rmnt`, `norafif` and `prevent-dialog`. The list also has 166 unsupported procedural cosmetic rules.
- EasyPrivacy: 94 lines sit in inactive conditional sections.

## Hide-only style actions

The pinned cookie list gained one accepted rule for a pseudo-element. The separate AdGuard Mobile App Banners snapshot (version `2.0.35.45`, SHA-256 `1e56785adc89a844fe8e08e051d035361cdff93a25d64462c0f356b476037a12`) gained 301. Five other mobile entries ending in the same declaration still require `:contains()` or `:matches-path()`.

To reproduce, compare the audit reports for those inputs against commit `6de4e58` by file and line number. Chromium 161 parsed all 302 newly accepted selectors as individual stylesheet rules. This checks syntax only. Of the 301 mobile entries, 139 shared at least one explicitly included hostname with a separate unsupported `:style()` rule mentioning overflow. This overlap flags possible scroll locks. It cannot tell us whether the rules apply on the same page. The [browser fixtures](BROWSER_FIXTURES.md) exercise a locked page and a delayed promotion.

## Loader behaviour found by the census

Recorded here only. Filtering is unchanged.

- Lines starting with `#@#`, `#?#` or `#$#` are read as hosts-file comments, so generic unhide rules like `#@#.ad` never load (`unsupported/generic-cosmetic-exception`).
- Hosts lines that `parseHostsFileLine` rejects (`127.0.0.1 localhost`, or more than one hostname) fall through to URL patterns that contain a space and cannot match.
- `#@#+js(name)` exceptions match the name exactly as written, so `#@#+js(aopr, …)` does not suppress `##+js(abort-on-property-read, …)`. Arguments are not compared.
- Scriptlet arguments are split on every comma, and names with a `.js` suffix are not recognised.
- `!#include` lines are ignored, so included sublists are never loaded.

## Limitations

The census counts what the loader stores, not whether a rule hides or blocks anything on a real site. "Accepted" does not mean equivalent to uBlock Origin. Selector validity, request type detection and scriptlet behaviour are covered by their own tests and the browser fixtures (A5). Counts depend on the `preparseTokens` environment.

## Query cleanup

`TestCleanupCompatibility` checks exact output with a small offline list. Set
`UBLPROXY_URL_LIST` to an absolute path to run the same cases against a local
copy of [Actually Legitimate URL Shortener Tool](https://raw.githubusercontent.com/DandelionSprout/adfilt/master/LegitimateURLShortener.txt).
The tests never fetch a list. A newer revision may change the expected output.
Check the version and hash before comparing measurements.

```sh
export UBLPROXY_URL_LIST="$PWD/tmp/url.txt"
sha256sum "$UBLPROXY_URL_LIST"
UBLPROXY_COMPAT_AUDIT="$UBLPROXY_URL_LIST" go test ./internal/blocklist -run 'Test(Cleanup|CompatAudit)' -count=1 -v
go test ./internal/blocklist -run '^$' -bench '^BenchmarkQueryCleanup$' -benchmem -count=5 -benchtime=150ms
go test ./internal/blocklist -run '^$' -bench '^BenchmarkCleanupScaling$' -benchmem
BENCH_FILTER_LISTS="$UBLPROXY_URL_LIST" go test . -run '^$' -bench '^BenchmarkFilterLists$/(match|load)' -benchmem -count=3 -benchtime=250ms
go test . -run 'TestRemoveParam(InterceptedRequest|CrossSiteScope)'
```

Version `25December2026v1` (SHA-256
`57f2d353b0a839fbf6b9ada9c131bacad20dfa5cb6b688d265f0fa3a48730266`)
loaded 3,080 removal rules, 48 removal exceptions, two network rules and
three scriptlets. The census reported zero unsupported or malformed lines.
Installing this whole list also enables actions beyond query cleanup.

All 12 synthetic requests matched their expected output with this snapshot.
Document requests lost campaign fields such as `utm_source`, `gclid` and
`fbclid`. The login callback kept its code, state and encoded redirect,
including a nested campaign field. Repeated values, flags, empty values
and escapes survived unless individually matched. The script and unknown
request kept `utm_source`. Steam lost `snr`, Amazon kept `smid`, and the
unsubscribe exception preserved `mkt_tok`. An AWS-style download kept the
entire signed query, even with campaign fields.

The loopback HTTPS tests check the request target received by the origin
with focused rules, including a navigation from another site and a script
from the same referring page. These are synthetic inputs. They do not
exercise live sign-in, validate signatures or establish that every rule
in the list removes only tracking fields.

### Local measurements

Medians on Linux amd64, AMD EPYC, Go 1.27.5, comparing commit `46851ad`
with the literal-name index. The cleanup benchmark checks the output
before timing and excludes parsing the list.

| Query | Before | Indexed | Allocations before → indexed |
| --- | ---: | ---: | ---: |
| Document with campaign fields | 414 µs | 41 µs | 1,323 → 18 |
| Login callback | 469 µs | 87 µs | 1,335 → 26 |
| Script | 264 µs | 17 µs | 1,058 → 12 |

The separate filter-list benchmark adds two probe rules. Its script query
including ordinary blocking went from 266 to 20 µs. Loading took 4.85 to
5.45 ms and retained heap grew from 2,143,832 to 2,333,304 bytes (about
185 KiB extra). Times vary by machine and load. These measure local rule
processing only.

The scaling benchmark varies unrelated literal rules and repeated pairs
independently. A lookup took 184 ns with one unrelated rule and 187 ns
with 3,000. Repeating a key with a failing URL condition took 4.1 µs
for 100 repetitions and 124 µs for 3,000. Each distinct literal decision
is reused within the request. Value expressions still run per pair.
