import type { Project } from "./project.mts";
import type { Specification, Location } from "./types.mts";
type Key = Location & { from: string };
export type Change = Key & {
  to?: string;
  destination?: string;
  skipped?: string;
};
import { isDeepStrictEqual } from "node:util";
import { read } from "./parse.mts";
import { dirname, relative, resolve, sep } from "node:path";
import {
  accessSync,
  constants,
  existsSync,
  realpathSync,
  statSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { within } from "./project.mts";
const url = /^[a-z][a-z0-9+.-]*:/i;
export function destination(root: string, file: Specification, name: string) {
  if (url.test(name)) return name;
  return resolve(
    name.startsWith("/") ? root : dirname(file.path),
    name.replace(/^\/+/, ""),
  );
}
function checkOriginal(file: Specification) {
  if (realpathSync(file.path) !== file.path || statSync(file.path).nlink !== 1)
    throw Error("Unsafe linked file: " + file.file);
  accessSync(file.path, constants.W_OK);
  if (readFileSync(file.path, "utf8") !== file.text)
    throw Error("File changed during migration: " + file.file);
}

export function migrate(project: Project, apply: boolean) {
  const changes: Change[] = [];
  const writes = [];
  const { root, local, findings } = project;
  for (const file of local) {
    const edits = [];
    const valid = (p: string) =>
      within(root, p) &&
      existsSync(p) &&
      within(root, realpathSync(p)) &&
      statSync(p).isFile();
    for (const d of file.docs) {
      if (url.test(d.name)) continue;
      const target = destination(root, file, d.name);
      const old = resolve(root, d.name);
      const record = { file: file.file, line: d.line, from: d.name };
      const skip = (reason: string) => {
        changes.push({ ...record, skipped: reason });
        findings.push({
          ...record,
          kind: "DOC-REVIEW",
          severity: "warning",
          detail: reason + " " + d.name,
        });
      };
      if (valid(target)) {
        if (
          !d.name.startsWith("/") &&
          valid(old) &&
          realpathSync(target) !== realpathSync(old)
        )
          skip("Ambiguous path");
        continue;
      }
      if (d.name.startsWith("/") || !valid(old)) {
        skip("Missing or outside root");
        continue;
      }
      const to = "/" + relative(root, old).split(sep).join("/");
      if (
        !d.editable ||
        !valid(resolve(root, to.slice(1))) ||
        file.docs.some(
          (x) => x !== d && destination(root, file, x.name) === old,
        )
      ) {
        skip("Shared key or collision");
        continue;
      }
      edits.push({ record, to, range: d.range });
    }
    let text = file.text;
    for (const {
      record,
      to,
      range: [start, end],
    } of edits.sort((a, b) => b.range[0] - a.range[0])) {
      if (edits.filter((x) => x.to === to).length > 1) {
        changes.push({ ...record, skipped: "Colliding destinations" });
        findings.push({
          ...record,
          kind: "DOC-REVIEW",
          severity: "warning",
          detail: "Colliding destinations",
        });
        continue;
      }
      changes.push({ ...record, to, destination: to.slice(1) });
      text = text.slice(0, start) + JSON.stringify(to) + text.slice(end);
    }
    if (text !== file.text) {
      const updated = read(file.file, file.path, text);
      if (
        updated.findings.some((f) => f.severity === "error") ||
        !isDeepStrictEqual(updated.requirements, file.requirements)
      )
        throw Error("Unsafe document rewrite: " + file.file);
      writes.push({ file, text });
    }
  }
  if (apply && !findings.some((x) => x.severity === "error")) {
    // Preflight the entire batch, then recheck for changes just before each write.
    for (const { file } of writes) checkOriginal(file);
    const written = [];
    for (const { file, text } of writes) {
      try {
        checkOriginal(file);
        writeFileSync(file.path, text);
        written.push(file.file);
      } catch (error) {
        throw Error(
          "Migration stopped at " +
            file.file +
            ": " +
            String(error) +
            ". Completed files: " +
            JSON.stringify(written),
        );
      }
    }
    return { changes, applied: true };
  }
  return { changes, applied: false };
}
