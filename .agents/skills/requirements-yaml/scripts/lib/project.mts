import type {
  Finding,
  Location,
  Link,
  Requirement,
  Specification,
} from "./types.mts";
export type Project = ReturnType<typeof project>;
import { execFileSync } from "node:child_process";
import { existsSync, realpathSync, statSync, readdirSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { compose, within } from "./includes.mts";
export { within };
export const ignored = [
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".turbo",
  "vendor",
];
export function git(cwd: string, ...args: string[]) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  });
}
export function project(target: string) {
  const selected = realpathSync(target);
  const explicit = statSync(selected).isFile();
  const scope = explicit ? dirname(selected) : selected;
  let root = "",
    tracked = false;
  try {
    root = realpathSync(git(scope, "rev-parse", "--show-toplevel").trimEnd());
    tracked = true;
  } catch {
    for (let dir = scope; ; dir = dirname(dir)) {
      if (existsSync(join(dir, "requirements.yaml"))) root = dir;
      if (dir === dirname(dir)) break;
    }
    if (!root && explicit) root = scope;
    if (!root) throw Error("No Git root or ancestor requirements.yaml found");
  }
  const paths = new Set<string>();
  if (tracked) {
    for (const f of git(
      root,
      "ls-files",
      "-z",
      "--cached",
      "--others",
      "--exclude-standard",
      "--",
      "requirements.yaml",
      "*/requirements.yaml",
    ).split("\0")) {
      if (!f || f.split("/").some((part) => ignored.includes(part))) continue;
      const path = join(root, f);
      if (
        existsSync(path) &&
        realpathSync(path) === path &&
        statSync(path).isFile()
      ) {
        let nested = false;
        for (let dir = dirname(path); dir !== root; dir = dirname(dir))
          if (existsSync(join(dir, ".git"))) nested = true;
        if (!nested) paths.add(path);
      }
    }
  } else {
    function walk(dir: string) {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, e.name);
        if (
          e.isDirectory() &&
          !ignored.includes(e.name) &&
          !existsSync(join(path, ".git"))
        )
          walk(path);
        if (e.isFile() && e.name === "requirements.yaml") paths.add(path);
      }
    }
    walk(root);
  }
  if (explicit) paths.add(selected);
  if (!paths.size) throw Error("No requirements.yaml found");
  const { files, groups } = compose(root, [...paths].sort());
  const selectedGroups = groups.filter(({ entry }) =>
    explicit ? entry.path === selected : within(scope, entry.path),
  );
  const scoped = new Set(selectedGroups.flatMap((g) => g.members));
  const local = [...scoped];
  const directories = new Map<string, Specification[]>();
  for (const { entry, members } of groups) {
    const dir = dirname(entry.path);
    if (!directories.has(dir)) directories.set(dir, []);
    directories.get(dir)!.push(...members);
  }
  function ancestors(dir: string) {
    const chain: Specification[] = [];
    for (; ; dir = dirname(dir)) {
      chain.unshift(...(directories.get(dir) ?? []));
      if (dir === root || dir === dirname(dir)) break;
    }
    return [...new Set(chain)];
  }
  const context = ancestors(scope);
  const index = new Map<string, Requirement>(),
    findings: Finding[] = [];
  const add = (
    r: Location & { id?: string },
    kind: string,
    detail: string,
    severity: Finding["severity"] = "error",
    id = r.id,
  ) =>
    findings.push({ file: r.file, line: r.line, severity, id, kind, detail });
  for (const f of files) {
    findings.push(
      ...f.findings.filter((x) => x.severity === "error" || scoped.has(f)),
    );
    for (const r of f.requirements) {
      const prev = index.get(r.id);
      if (prev)
        add(
          r,
          "DUPLICATE-ID",
          "Also declared at " + prev.file + ":" + prev.line,
        );
      else index.set(r.id, r);
    }
  }
  const uses = new Map<string, string[]>();
  for (const { entry, members } of groups)
    for (const role of members.flatMap((f) => f.used)) {
      if (!uses.has(role.name)) uses.set(role.name, []);
      uses.get(role.name)!.push(entry.path);
    }
  for (const group of groups) {
    const { entry, members } = group;
    const dir = dirname(entry.path);
    const roles = ancestors(dir).flatMap((p) => p.roles);
    for (const r of members.flatMap((f) => f.roles)) {
      const conflict = roles.find(
        (x) => x.name === r.name && x.description !== r.description,
      );
      if (conflict && roles.indexOf(conflict) < roles.indexOf(r))
        add(r, "ROLE-CONFLICT", "Conflicts with " + conflict.file +
          " in " + entry.file, "error", r.name);
      if (
        selectedGroups.includes(group) &&
        !uses.get(r.name)?.some((path) => within(dir, path))
      )
        add(r, "ROLE-UNUSED", "No matching heading under " + entry.file,
          "warning", r.name);
    }
    if (selectedGroups.includes(group) && roles.length)
      for (const r of members.flatMap((f) => f.used))
        if (!roles.some((x) => x.name === r.name))
          add(r, "ROLE-UNDEFINED", "Missing role definition in " + entry.file,
            "warning", r.name);
  }
  const links: Link[] = [];
  for (const f of files) {
    for (const r of f.references) {
      if (!f.requirements.some((x) => x.id === r.source))
        add(
          r,
          "UNKNOWN-SOURCE",
          "Source must be declared in this file",
          "error",
          r.source,
        );
      const seen = new Set<string>();
      for (const { id, line } of r.targets) {
        const edge = { file: r.file, line, source: r.source, id };
        links.push(edge);
        if (!index.has(id))
          add(edge, "BROKEN-REFERENCE", "Unknown target from " + r.source);
        if (scoped.has(f)) {
          if (id === r.source)
            add(edge, "SELF-REFERENCE", "Source references itself", "warning");
          if (seen.has(id))
            add(
              edge,
              "DUPLICATE-REFERENCE",
              "Repeated target from " + r.source,
              "warning",
            );
        }
        seen.add(id);
      }
    }
  }
  return {
    root,
    scope,
    tracked,
    files,
    groups,
    local,
    context,
    index,
    links,
    findings,
  };
}
