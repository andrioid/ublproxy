import type { Project } from "./project.mts";
import type { Requirement } from "./types.mts";
import type { SpawnSyncReturns } from "node:child_process";
import { basename } from "node:path";
import { git, ignored } from "./project.mts";
import { ID } from "./parse.mts";
const candidate = "[A-Za-z0-9]*[A-Z][A-Z0-9]*-[0-9]{2,}[A-Za-z0-9]*";
export function citations(
  p: Project,
  requirements: Requirement[],
  disabled: boolean,
) {
  if (disabled || !p.tracked)
    return {
      coverageRan: false,
      coverageReason: disabled ? "disabled" : "outside Git",
    };
  const excluded = [
    // A copied specification can have any basename.
    "*.yaml",
    "*.yml",
    "*.md",
    "*.mdx",
    "*.txt",
    "*.rst",
    "*.html",
    "docs/**",
    ...ignored.map((d) => d + "/**"),
    ...p.local.map((f) => basename(f.path)),
  ];
  let output = "";
  try {
    output = git(
      p.scope,
      "grep",
      "-I",
      "--untracked",
      "--no-color",
      "-hoE",
      candidate,
      "--",
      ".",
      ...[...new Set(excluded)].map((x) => ":(exclude,glob,icase)**/" + x),
    );
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    const err = error as Error & Partial<SpawnSyncReturns<string>>;
    if (err.status !== 1 || err.stdout || err.stderr) {
      const detail = err.stderr || err.message;
      p.findings.push({ severity: "warning", kind: "SCAN-FAILED", detail });
      return { coverageRan: false, coverageReason: detail };
    }
  }
  const cited = new Set(output.split("\n").filter((t) => ID.test(t)));
  const prefixes = new Set([...p.index.keys()].map((id) => id.split("-")[0]));
  for (const { id, line, file, deferred } of requirements) {
    if (!deferred && !cited.has(id))
      p.findings.push({
        file,
        line,
        id,
        severity: "info",
        kind: "UNCITED",
        detail: "No code citation in selected scope",
      });
  }
  for (const id of cited) {
    if (p.index.get(id)?.deferred)
      p.findings.push({
        id,
        severity: "warning",
        kind: "DEFERRED-CITED",
        detail: "Deferred requirement cited in code",
      });
    if (!p.index.has(id) && prefixes.has(id.split("-")[0]))
      p.findings.push({
        id,
        severity: "warning",
        kind: "UNKNOWN-ID",
        detail: "Unknown ID under a known prefix",
      });
  }
  return { coverageRan: true, coverageReason: null, cited: [...cited].sort() };
}
