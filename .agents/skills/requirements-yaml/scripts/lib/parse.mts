import type { ParsedNode } from "yaml";
import type { Finding, Specification, Reference } from "./types.mts";
type Position = { range: readonly number[] } | null;
type Entry = (name: string, key: ParsedNode, value: ParsedNode | null) => void;
import { readFileSync } from "node:fs";
import {
  parseDocument,
  isMap,
  isSeq,
  isScalar,
  isAlias,
  LineCounter,
} from "../vendor/yaml.mjs";

export const ID = /^[A-Z][A-Z0-9]*-[0-9]{2,}$/;
const group = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$/;

export function read(
  file: string,
  path: string,
  text = readFileSync(path, "utf8"),
) {
  const lines = new LineCounter();
  const result: Specification = {
    file,
    path,
    text,
    includes: [],
    requirements: [],
    roles: [],
    used: [],
    docs: [],
    references: [],
    statements: [],
    findings: [],
  };
  const line = (n: Position) => lines.linePos(n?.range?.[0] ?? 0).line;
  function issue(
    node: Position,
    kind: string,
    detail: string,
    id?: string,
    severity: Finding["severity"] = "error",
  ) {
    result.findings.push({
      file,
      line: line(node),
      kind,
      detail,
      id,
      severity,
    });
  }
  const warn = (n: Position, k: string, d: string, id?: string) =>
    issue(n, k, d, id, "warning");
  try {
    const doc = parseDocument(text, {
      lineCounter: lines,
      prettyErrors: false,
      uniqueKeys: false,
      logLevel: "silent",
    });
    for (const err of [...doc.errors, ...doc.warnings])
      issue({ range: err.pos }, "INVALID-YAML", err.message);
    if (result.findings.length) return result;
    // Enforce the parser's expansion budget before walking the bounded format tree.
    doc.toJS({ maxAliasCount: 100 });
    function deref(n: ParsedNode | null) {
      // resolve() widens the target to an arbitrary node. All nodes here
      // belong to the unmodified parsed document and retain source ranges.
      return isAlias(n) ? (n.resolve(doc) as ParsedNode | undefined) : n;
    }
    function scalar(n: ParsedNode | null) {
      const value = deref(n);
      if (
        isScalar(value) &&
        typeof value.value === "string" &&
        value.value.trim()
      )
        return value.value;
      issue(n, "INVALID-STRUCTURE", "Expected a non-empty string");
    }
    function map(n: ParsedNode | null, visit: Entry, ids = false) {
      const obj = deref(n);
      if (!isMap(obj) || !obj.items.length)
        return issue(n, "INVALID-STRUCTURE", "Expected a non-empty mapping");
      const seen = new Set();
      for (const { key, value } of obj.items) {
        const name = scalar(key);
        if (!name || !key) continue;
        if (seen.has(name) && !ids) issue(key, "DUPLICATE-KEY", name);
        seen.add(name);
        visit(name, key, value);
      }
    }
    function list(
      n: ParsedNode | null,
      visit: (s: string, item: Position) => void,
    ) {
      const seq = deref(n);
      if (!isSeq(seq) || !seq.items.length)
        return issue(n, "INVALID-STRUCTURE", "Expected a non-empty list");
      for (const item of seq.items) {
        const s = scalar(item);
        if (s) visit(s, item);
      }
    }
    function requirement(
      section: string,
      area: string,
      role: string | null,
      name: string,
      key: ParsedNode,
      value: ParsedNode | null,
    ) {
      const deferred = section === "deferred";
      const id = deferred ? name.replace(/^\[deferred\] /, "") : name;
      if (!ID.test(id) || (deferred && name === id))
        return issue(key, "INVALID-ID", name);
      const entry = {
        id,
        file,
        line: line(key),
        section,
        area,
        role,
        deferred,
        text: scalar(value),
      };
      result.requirements.push(entry);
      const s = entry.text;
      if (!s || !value) return;
      if (!/^.*\S; so that (?:\[\?\] )?[^.\s]/.test(s))
        warn(key, "NO-SO-THAT", "Expected capability; so that value.", id);
      if (!s.endsWith(".")) warn(key, "NO-PERIOD", "Missing final period", id);
      if (s.includes("; verified when "))
        warn(
          key,
          "LEGACY-VERIFIED-WHEN",
          "Move verification to specs or tests",
          id,
        );
      if (role && /^i can\b/i.test(s))
        warn(key, "I-CAN-PREFIX", "Start with a verb", id);
      if (/\n/.test(s) || lines.linePos(value.range[1] - 1).line !== line(key))
        warn(key, "MULTILINE", "Use one line", id);
      if (s.includes("[?]"))
        issue(key, "UNCONFIRMED", "Confirm assumed rationale", id, "info");
    }
    map(doc.contents, (section, top, body) => {
      if (!group.test(section)) return issue(top, "INVALID-SECTION", section);
      if (["goals", "non_goals"].includes(section))
        return list(body, (text, n) => {
          result.statements.push({ file, line: line(n), section, text });
          if (text.includes("[?]"))
            warn(n, "INVALID-STATEMENT", "Goals must be human-confirmed");
        });
      if (section === "includes")
        return list(body, (name, n) => {
          result.includes.push({ file, name, line: line(n) });
        });
      if (section === "references")
        return map(body, (source, k, targets) => {
          const ref: Reference = { file, line: line(k), source, targets: [] };
          result.references.push(ref);
          list(targets, (id, n) => ref.targets.push({ id, line: line(n) }));
        });
      if (section === "docs" || section === "roles")
        return map(body, (name, k, v) => {
          const desc = scalar(v);
          if (section === "roles") {
            if (!/^[a-z][a-z0-9]*(?:[ _-][a-z0-9]+)*$/.test(name))
              issue(k, "INVALID-ROLE", name);
            result.roles.push({ file, name, line: line(k), description: desc });
          } else
            result.docs.push({
              file,
              name,
              line: line(k),
              description: desc,
              range: k.range,
              // An anchored map can also supply keys to a requirement group.
              editable:
                isMap(body) &&
                !body.anchor &&
                isScalar(k) &&
                !k.anchor &&
                !k.tag,
            });
        });
      map(body, (area, a, entries) => {
        if (!group.test(area)) issue(a, "INVALID-GROUP", area);
        let shape: string | undefined;
        map(
          entries,
          (name, k, v) => {
            const heading =
              section === "functional" && name.match(/^As (.+), I can$/);
            const current = heading ? "roles" : "direct";
            if (shape && shape !== current)
              issue(
                k,
                "INVALID-STRUCTURE",
                "Mixed role headings and direct IDs",
              );
            shape = current;
            if (!heading) return requirement(section, area, null, name, k, v);
            const role = heading[1].replace(/^(?:an?|the)\s+/i, "").trim();
            if (result.used.some((x) => x.area === area && x.name === role))
              issue(k, "DUPLICATE-KEY", name);
            result.used.push({ file, line: line(k), name: role, area });
            map(
              v,
              (id, key, val) => requirement(section, area, role, id, key, val),
              true,
            );
          },
          true,
        );
      });
    });
  } catch (err) {
    issue(
      null,
      "INVALID-YAML",
      err instanceof Error ? err.message : String(err),
    );
  }
  return result;
}
