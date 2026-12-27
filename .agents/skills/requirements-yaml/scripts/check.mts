#!/usr/bin/env node
import type { Finding } from "./lib/types.mts";
import type { Project } from "./lib/project.mts";
import { relative } from "node:path";
import { project } from "./lib/project.mts";
import { citations } from "./lib/citations.mts";
import { destination, migrate } from "./lib/docs.mts";
const usage = `node check.mts <command> [--json]
 check [dir|file] [--strict] [--include-inherited] [--no-coverage]
 effective [dir]
 resolve ID
 references ID
 migrate-docs [dir] [--apply]`;
const args = process.argv.slice(2);
const flag = (x: string) => args.includes("--" + x);
function execute(p: Project, command: string, arg: string) {
  const { local, context, links, index, root } = p;
  if (command === "check") {
    const selected = flag("include-inherited")
      ? [...new Set([...context, ...local])]
      : local;
    const reqs = selected.flatMap((f) => f.requirements);
    const scan = citations(p, reqs, flag("no-coverage"));
    return {
      ...scan,
      files: selected.map((f) => f.file),
      counts: {
        requirements: reqs.length,
        deferred: reqs.filter((x) => x.deferred).length,
        unresolved: reqs.filter((x) => x.text?.includes("[?]")).length,
      },
    };
  } else if (command === "effective") {
    return {
      files: context.map((f) => f.file),
      statements: context.flatMap((f) => f.statements),
      roles: context.flatMap((f) => f.roles),
      docs: context.flatMap((f) =>
        f.docs.map(({ name, description, file }) => ({
          file,
          name,
          description,
          target: destination(root, f, name),
        })),
      ),
      requirements: context.flatMap((f) => f.requirements),
      references: links.filter((l) => context.some((f) => f.file === l.file)),
    };
  }
  if (command === "migrate-docs") return migrate(p, flag("apply"));
  const requirement = index.get(arg);
  if (!requirement)
    throw Error("Unknown requirement ID: " + (arg || "(missing)"));
  const outgoing = links.filter((l) => l.source === arg);
  const incoming = links.filter((l) => l.id === arg);
  return {
    requirement,
    consumers: p.groups
      .filter(({ members }) => members.some((f) => f.file === requirement.file))
      .map(({ entry }) => entry.file),
    outgoing,
    incoming,
    direct:
      command === "resolve" ? outgoing.map((l) => index.get(l.id)) : undefined,
  };
}
function run() {
  const [command = "check", arg, ...rest] = args.filter(
    (a) => !a.startsWith("-"),
  );
  const options: Record<string, string[]> = {
    check: ["--strict", "--include-inherited", "--no-coverage"],
    effective: [],
    resolve: [],
    references: [],
    "migrate-docs": ["--apply"],
  };
  if (
    !Object.hasOwn(options, command) ||
    rest.length ||
    args.some(
      (a) =>
        a.startsWith("-") && a !== "--json" && !options[command].includes(a),
    )
  )
    throw Error(usage);
  const lookup = ["resolve", "references"].includes(command);
  const p = project(lookup ? "." : arg || ".");
  const { findings, root } = p;
  const result = execute(p, command, arg);
  const total = (severity: Finding["severity"]) =>
    findings.filter((f) => f.severity === severity).length;
  const counts = {
    ...("counts" in result ? result.counts : {}),
    errors: total("error"),
    warnings: total("warning"),
    info: total("info"),
  };
  const report = {
    command,
    root,
    scope: relative(root, p.scope) || ".",
    findings,
    ...result,
    counts,
  };
  process.exitCode =
    report.counts.errors || (flag("strict") && report.counts.warnings) ? 1 : 0;
  if (flag("json")) console.log(JSON.stringify(report, null, 2));
  else {
    const { findings, counts, ...details } = report;
    if ("coverageRan" in report) {
      console.log(
        report.scope +
          " · " +
          counts.requirements +
          " requirements, " +
          counts.deferred +
          " deferred, " +
          counts.unresolved +
          " unconfirmed",
      );
      if (!report.coverageRan)
        console.log("Citation scan skipped: " + report.coverageReason);
    } else console.log(JSON.stringify(details, null, 2));
    for (const f of findings)
      console.log(
        [f.severity, f.file && f.file + ":" + f.line, f.kind, f.id, f.detail]
          .filter(Boolean)
          .join(" "),
      );
    console.log(
      counts.errors +
        " errors, " +
        counts.warnings +
        " warnings, " +
        counts.info +
        " informational",
    );
  }
}
try {
  if (flag("help")) console.log(usage);
  else run();
} catch (error) {
  const err = error instanceof Error ? error : Error(String(error));
  if (flag("json"))
    console.log(JSON.stringify({ error: err.message, findings: [] }));
  else console.error(err.message);
  process.exitCode = 2;
}
