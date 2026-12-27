---
name: requirements-yaml
description: Author, edit, and review scoped requirements.yaml files with inherited constraints and cross-project references — one line per requirement, grouped into functional / non_functional / deferred plus optional goals / non_goals lists, domain sections, and a docs map of supporting references. Use when creating or maintaining a requirements.yaml, adding or revising requirements, or checking that a requirements file follows the format.
version: 0.11.0
---

# requirements-yaml

Write one line per requirement. The checker verifies structure. Review intent yourself.

## Scope and authority

Start at the selected directory or current working directory. Find the Git root,
or outside Git the highest ancestor with requirements.yaml. Read every file on
the path down to the selected directory. Manage that subtree, including
descendants. Files add goals, boundaries, roles, docs and requirements. Never
override or weaken inherited rules. Flag contradictions. Package dependencies
do not imply inheritance. Shared capabilities may require different work in
each app. Apply relevant constraints wherever code changes.

Explicit instructions authorize the stated work. Judge specification edits by
which scopes they affect, including every subtree that inherits a shared rule.
Mechanical changes such as typo fixes may touch any relevant file if they
preserve meaning and applicability.

Authoring and discovery may change meaning within the requested task and scope.
During implementation, make only requested semantic edits and report them.
Before changing meaning beyond the authorized task or scope, explain the intent
and affected scopes and wait for approval. Approval covers that decision without
requiring a second review of the wording. Show the resulting diff. Never weaken
or remove requirements to make code pass.

## Includes

Use an optional non-empty `includes` list to split a specification or reuse
standards. For example, `includes: [accounts.yaml, standards/tech.yaml]` can
be the entire file. Resolve explicit paths relative to the declaring file.
Use forward slashes and stay inside the project, even through symlinks.
Reject globs, absolute paths, URLs, missing files and include cycles.

Follow includes recursively for every applicable `requirements.yaml`. All
sections apply in the consuming scope and its descendants. Count a source
once per scope even when reached by several paths. Only `requirements.yaml`
also starts a directory scope of its own. Preserve IDs and move reference
sources with their declarations. Adjust doc paths to preserve their targets.

Before editing shared content, check every consuming entry point and its
descendants. Use `resolve ID` for the source and `consumers` list. For files
without IDs follow incoming includes back to all entry points. Seek approval
for semantic impact beyond the authorized scope.

## Line grammar

```
<ID>: <capability>; so that <value>.
```

- **capability** — what the actor or system is able to do. Under a role heading,
  start with the verb; the heading already says "I can".
- **so that** — why it matters.
- One line, ending in a period; `; ` tight, no space before the `;`.
- Quote the value if it contains `: ` or ` #` or starts with a YAML indicator
  (`- ? : , [ ] { } # & * ! | > ' " % @` or backtick).

## Capability and value

Functional lines answer what a role can accomplish and what value that brings.
Roles include people, developers, software and automated processes. Keep both
clauses independent of implementation. Could materially different solutions
satisfy this unchanged? Move mechanisms, UI controls and test procedures out.

Non-functional lines state qualities or constraints and why they matter.
Explicitly mandated languages, protocols, frameworks and standards belong here.
Never invent a mandate or infer one merely from existing code. Keep detailed
design, acceptance procedures and edge cases in docs, specs or tests.

## Structure

```yaml
# requirements-yaml
goals:                          # optional — the distilled vision
  - <one-line goal…>
non_goals:                      # optional — boundaries, not roadmap
  - <one-line boundary…>
includes: [requirements.tech.yaml]  # optional, relative to this file
roles:                          # optional — actors named in role headings
  <role>: <who they are and their authority>
functional:
  <area>:                       # snake_case system area
    As a <role>, I can:
      <ID>: <verb…>; so that <value>.
non_functional:
  <quality>:                    # snake_case: security, performance, ...
    <ID>: <property…>; so that <value>.
deferred:
  <area>:
    "[deferred] <ID>": <future…>; so that <value>.
references:
  <local ID>: [<related ID>, <another ID>]
docs:                           # optional; last — filename -> when to read it
  <filename>: <what it is, and when to read it>
```

- Include only needed sections, at least one per file. A child may contain
  only non-functional requirements or docs. Prefer explicit YAML over anchors
  and aliases. The checker limits alias expansion.
- A project may add top-level **domain sections** with the `non_functional` shape
  (`group → {ID: line}`).
- Order is presentational; by convention `goals`/`non_goals` first, `docs` last.
- Keep the header comment: a one-line grammar reminder and the
  `# requirements-yaml` provenance line.

## Goals and non-goals

Plain one-line YAML list items — no IDs, roles, `so that`, or `[?]`. `goals` are
the vision the requirements serve; `non_goals` are boundaries the project will
never cross. `non_goals` is *not ever*; `deferred` is *not yet*.

The human owns both lists. Record entries the human supplies for adoption.
When asked, draft or refine wording in conversation and wait for human approval
before putting it in the specification. Never infer goals or non-goals from
code. Leave the sections absent until the human supplies or approves entries.

## Roles

Keys are bare role names matching `As a <role>` headings (`As an admin` →
`admin`); values are one-line descriptions, not requirements. Add the map when
roles are non-obvious or differ in authority; keep it in sync with the headings.

## Docs

Resolve paths relative to their declaring file, even when inherited. A leading
slash selects the repository root. URLs remain unchanged. The values say what the document is and when to
read it (`docs/glossary.md: the ubiquitous language — read before naming
anything.`). Read listed docs before adding to an area they cover.

## IDs

`PREFIX-NN`, uppercase, zero-padded (`ACC-01`), unique across the repository. Stable
forever — never renumber or reuse. Check the global index and known historical IDs before allocation. Deferred IDs
are quoted and prefixed: `"[deferred] PAY-01"`.

## References

Use an optional references map. Keys must be IDs declared in this file. Values
are non-empty lists of related global IDs. Use bare IDs even for deferred items.
Read direct links and relevant reverse links. Follow deeper links as needed,
tracking visited IDs. Cycles are allowed. A link neither imports a whole file
nor grants implementation or editing permission.

## Traceability

Keep status outside YAML. Cite the ID in the relevant test or check and in
any implementing commit or PR. Verify satisfaction separately.

## `[?]` — unconfirmed

`[?]` right after a clause keyword marks the clause as assumed:

```
BIL-01: charge a saved card on renewal; so that [?] subscriptions continue without re-entry.
```

Expected in discovered drafts; a settled file has none left.

## Checking

Run the bundled script from the project using its installed skill path outside
`node_modules`. Use Node 22.18+ on the 22.x line or Node 24+.

```
node <skill>/scripts/check.mts check [dir] [--strict] [--include-inherited] [--no-coverage]
node <skill>/scripts/check.mts effective [dir]
node <skill>/scripts/check.mts resolve ID
node <skill>/scripts/check.mts references ID
node <skill>/scripts/check.mts migrate-docs [dir]
```

All support --json. Only migrate-docs with explicit --apply writes files.
Preview and review first. Check reports global integrity errors and scoped
warnings. Strict mode also fails on warnings. UNCITED and unconfirmed rationale
are informational. UNKNOWN-ID and DEFERRED-CITED warrant investigation.
Citation scans use Git and include nonignored untracked code. References never
count. Without tooling, walk ancestors, inspect repository files for IDs and
search code manually. Review semantics independently.

## Companion skills

- **requirements-implement** — build from a requirement: test, implement, cite the ID.
- **requirements-discover** — reverse-engineer a `requirements.yaml` from code.

## Scaffolding

Vendor these into the repo root from the tag matching this skill's version:

- `https://raw.githubusercontent.com/andrioid/requirements-yaml/v0.11.0/requirements.template.yaml`
  — save as `requirements.yaml`, keep its header.
- `https://raw.githubusercontent.com/andrioid/requirements-yaml/v0.11.0/requirements.schema.json`
  — optional editor aid for structure only; this skill stays authoritative.

Offline, the Structure skeleton above is enough to hand-build a starter.

### New project

1. Vendor the template, keep its header comment (through the `$schema` line), and
   delete every example entry — none of them are yours, including the example
   `goals` and `non_goals`.
2. Draft from what the user gave (pitch, README, conversation); ask only for gaps.
   Fill in this order:
   - `goals` / `non_goals` — ask the human; record only supplied or approved entries.
   - `roles` — only if actors differ in authority.
   - `functional` areas — `snake_case`, one prefix each (`accounts` → `ACC`), starting with an unused ID.
   - Requirements per area. Rationale the user stated is settled; rationale you
     supplied gets `[?]`.
   - `non_functional` — ask about security, performance, and privacy; they are
     the easiest to miss.
   - `deferred` — whatever the user called "later".
   - `docs` — only documents that exist.
3. Run the checker. Review findings before handing off to **requirements-implement**.

## Versioning

The skill's frontmatter `version` is the contract; a `requirements.yaml` carries
only the provenance line. Update with `npx skills update`; if the grammar changed,
migrate in place per `CHANGELOG.md`.
