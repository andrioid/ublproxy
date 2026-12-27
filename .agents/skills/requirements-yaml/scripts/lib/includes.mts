import { realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { read } from "./parse.mts";
import type { Specification } from "./types.mts";

export function within(parent: string, path: string) {
  const rel = relative(parent, path);
  return rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel);
}

// Index declarations once, then expand each entry point independently.
export function compose(root: string, paths: string[]) {
  const sources = new Map<string, Specification>();
  const edges = new Map<Specification, Specification[]>();
  const active = new Set<string>();

  function load(path: string): Specification {
    const known = sources.get(path);
    if (known) return known;
    const file = read(relative(root, path), path);
    sources.set(path, file);
    active.add(path);
    const children: Specification[] = [];
    edges.set(file, children);
    for (const { name, line } of file.includes) {
      function error(kind: string, detail: string) {
        file.findings.push({
          file: file.file, line, severity: "error", kind, detail,
        });
      }
      const target = resolve(dirname(path), name);
      if (/^(?:\/|[a-z][a-z0-9+.-]*:)|[\\*?\[\]{}\x00-\x1f]/i.test(name) ||
          !within(root, target)) {
        error("INVALID-INCLUDE", "Expected an explicit relative file path: " + name);
        continue;
      }
      let canonical: string;
      try {
        canonical = realpathSync(target);
        if (!within(root, canonical) || !statSync(canonical).isFile()) {
          error("INVALID-INCLUDE", "Expected a file inside the project: " + name);
          continue;
        }
      } catch {
        error("INVALID-INCLUDE", "Cannot resolve " + name);
        continue;
      }
      if (active.has(canonical)) {
        const chain = [...active, canonical].map((p) => relative(root, p));
        error("INCLUDE-CYCLE", chain.join(" -> "));
        continue;
      }
      children.push(load(canonical));
    }
    active.delete(path);
    return file;
  }

  const groups = paths.map((path) => {
    const entry = load(path);
    const members = new Set<Specification>();
    function visit(file: Specification) {
      if (members.has(file)) return;
      members.add(file);
      for (const child of edges.get(file)!) visit(child);
    }
    visit(entry);
    return { entry, members: [...members] };
  });
  return { files: [...sources.values()], groups };
}
