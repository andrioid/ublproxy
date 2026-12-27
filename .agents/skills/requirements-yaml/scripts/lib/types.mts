import type { Range } from "yaml";

export interface Location {
  file: string;
  line: number;
}
export interface Finding extends Partial<Location> {
  severity: "error" | "warning" | "info";
  id?: string;
  kind: string;
  detail: string;
}
export interface Requirement extends Location {
  id: string;
  section: string;
  area: string;
  role: string | null;
  deferred: boolean;
  text?: string;
}
export interface Reference extends Location {
  source: string;
  targets: { id: string; line: number }[];
}
export interface Link extends Location {
  source: string;
  id: string;
}
interface NamedEntry extends Location {
  name: string;
  description?: string;
}
export interface Specification {
  file: string;
  path: string;
  text: string;
  includes: (Location & { name: string })[];
  requirements: Requirement[];
  references: Reference[];
  roles: NamedEntry[];
  used: (Location & { name: string; area: string })[];
  docs: (NamedEntry & { range: Range; editable: boolean })[];
  statements: (Location & { section: string; text: string })[];
  findings: Finding[];
}
