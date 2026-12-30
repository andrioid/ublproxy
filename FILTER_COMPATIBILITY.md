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
- `unsupported/removeparam-exception-broadened` flags a parameter exception stored in the general allowlist. It can cancel an unrelated block while failing to protect the named parameter (issue #52).
- `unsupported/generic-scriptlet-exception` identifies a generic scriptlet exception dropped as a comment. A parseable name still counts in the scriptlet inventory.
- `unsupported/popup`: `$popup`-only rules are stored, but no proxied request is a popup.
- `unsupported/options-only`: valid elsewhere (`$removeparam=fbclid` applies to every URL), but `Compile` requires a pattern.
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
| EasyList Cookie | 29,254 | 25,658 | 943 | 2,653 | 0 |

- EasyList: 2,714 `$popup` rules, 301 extended cosmetic rules (`#?#`, `#$#`), 45 `selector { css }` rules and 7 options-only rules.
- EasyList Cookie: 2,426 calls to unimplemented scriptlets. These are `set-cookie` (1,961), `set-local-storage-item` (418), `set-session-storage-item` (24), `rc` (12, which is aliased to the missing `remove-class`), `set-cookie-reload`, `remove-class`, `rmnt`, `norafif` and `prevent-dialog`. The list also has 167 procedural cosmetic rules.
- EasyPrivacy: 94 lines sit in inactive conditional sections.

## Loader behaviour found by the census

Recorded here only. Filtering is unchanged.

- Lines starting with `#@#`, `#?#` or `#$#` are read as hosts-file comments, so generic unhide rules like `#@#.ad` never load (`unsupported/generic-cosmetic-exception`).
- Hosts lines that `parseHostsFileLine` rejects (`127.0.0.1 localhost`, or more than one hostname) fall through to URL patterns that contain a space and cannot match.
- `#@#+js(name)` exceptions match the name exactly as written, so `#@#+js(aopr, …)` does not suppress `##+js(abort-on-property-read, …)`. Arguments are not compared.
- Scriptlet arguments are split on every comma, and names with a `.js` suffix are not recognised.
- `!#include` lines are ignored, so included sublists are never loaded.

## Limitations

The census counts what the loader stores, not whether a rule hides or blocks anything on a real site. "Accepted" does not mean equivalent to uBlock Origin. Selector validity, request type detection and scriptlet behaviour are covered by their own tests and the browser fixtures (A5). Counts depend on the `preparseTokens` environment.
