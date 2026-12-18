import crypto from "node:crypto";
import type { Remediation, VaultEntry } from "./types.js";
import { sha256Hex } from "./scanner.js";

function nowIso(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function makeIncidentId(): string {
  const stamp = new Date()
    .toISOString()
    .replace(/[-:]/g, "")
    .replace(/\.\d{3}Z$/, "Z");
  const suffix = crypto.randomBytes(4).toString("hex");
  return `${stamp}-${suffix}`;
}

export function createUnifiedDiff(
  original: string,
  proposed: string,
  fileName: string
): string {
  const before = original.split("\n");
  const after = proposed.split("\n");
  const lines: string[] = [`--- a/${fileName}`, `+++ b/${fileName}`];

  // Line-by-line context diff suitable for reviewing surgical removals
  let i = 0;
  let j = 0;
  while (i < before.length || j < after.length) {
    if (i < before.length && j < after.length && before[i] === after[j]) {
      i++;
      j++;
      continue;
    }
    const startBefore = Math.max(0, i - 2);
    const startAfter = Math.max(0, j - 2);
    const hunkLines: string[] = [];
    for (let c = startBefore; c < i; c++) {
      hunkLines.push(` ${before[c]}`);
    }
    let removed = 0;
    let added = 0;
    // Sync forward until next matching line or end
    while (i < before.length || j < after.length) {
      if (i < before.length && j < after.length && before[i] === after[j]) {
        break;
      }
      // Look ahead in after for before[i]
      let foundInAfter = -1;
      if (i < before.length) {
        for (let k = j; k < Math.min(after.length, j + 8); k++) {
          if (after[k] === before[i]) {
            foundInAfter = k;
            break;
          }
        }
      }
      // Look ahead in before for after[j]
      let foundInBefore = -1;
      if (j < after.length) {
        for (let k = i; k < Math.min(before.length, i + 8); k++) {
          if (before[k] === after[j]) {
            foundInBefore = k;
            break;
          }
        }
      }
      if (foundInBefore !== -1 && (foundInAfter === -1 || foundInBefore - i <= foundInAfter - j)) {
        while (i < foundInBefore) {
          hunkLines.push(`-${before[i]}`);
          i++;
          removed++;
        }
      } else if (foundInAfter !== -1) {
        while (j < foundInAfter) {
          hunkLines.push(`+${after[j]}`);
          j++;
          added++;
        }
      } else {
        if (i < before.length) {
          hunkLines.push(`-${before[i]}`);
          i++;
          removed++;
        }
        if (j < after.length) {
          hunkLines.push(`+${after[j]}`);
          j++;
          added++;
        }
      }
    }
    const endContext = Math.min(before.length, i + 2);
    const contextBeforeCount = i - startBefore - removed;
    const contextAfterCount = endContext - i;
    for (let c = i; c < endContext; c++) {
      hunkLines.push(` ${before[c]}`);
    }
    const totalBefore = contextBeforeCount + removed + contextAfterCount;
    const totalAfter = contextBeforeCount + added + contextAfterCount;
    lines.push(
      `@@ -${startBefore + 1},${totalBefore} +${startAfter + 1},${totalAfter} @@`
    );
    lines.push(...hunkLines);
    i = endContext;
    j = Math.min(after.length, j + contextAfterCount);
  }

  return lines.join("\n") + "\n";
}

export class VaultStore {
  private entries = new Map<string, VaultEntry>();

  storeSurgical(params: {
    site: string;
    path: string;
    logical_path: string;
    original: string;
    proposed: string;
    rule_ids: string[];
  }): VaultEntry {
    const incidentId = makeIncidentId();
    const diff = createUnifiedDiff(params.original, params.proposed, params.path);
    const now = nowIso();
    const entry: VaultEntry = {
      incident_id: incidentId,
      site: params.site || "unscoped",
      kind: "file",
      path: params.path,
      logical_path: params.logical_path,
      action: "surgical",
      rule_ids: [...params.rule_ids],
      created_at: now,
      applied_at: now,
      restored_at: null,
      sha256_before: sha256Hex(params.original),
      sha256_after: sha256Hex(params.proposed),
      original_content: params.original,
      proposed_content: params.proposed,
      diff,
    };
    this.entries.set(incidentId, entry);
    return entry;
  }

  storeQuarantine(params: {
    site: string;
    path: string;
    logical_path: string;
    original: string;
    rule_ids: string[];
  }): VaultEntry {
    const incidentId = makeIncidentId();
    const now = nowIso();
    const entry: VaultEntry = {
      incident_id: incidentId,
      site: params.site || "unscoped",
      kind: "file",
      path: params.path,
      logical_path: params.logical_path,
      action: "quarantine",
      rule_ids: [...params.rule_ids],
      created_at: now,
      applied_at: now,
      restored_at: null,
      sha256_before: sha256Hex(params.original),
      sha256_after: null,
      original_content: params.original,
      proposed_content: null,
      diff: `archivo puesto en cuarentena y eliminado del sitio: ${params.path}\n`,
      quarantined: true,
    };
    this.entries.set(incidentId, entry);
    return entry;
  }

  seedDbRowExample(params: {
    incident_id: string;
    site: string;
    table: string;
    column: string;
    original: string;
    proposed: string;
    created_at: string;
  }): void {
    const identifier = `${params.table}.${params.column}#12`;
    const entry: VaultEntry = {
      incident_id: params.incident_id,
      site: params.site,
      kind: "db_row",
      table: params.table,
      column: params.column,
      path: identifier,
      logical_path: identifier,
      action: "surgical" as Remediation,
      rule_ids: ["A360-DB-SCRIPT-INJECTION"],
      created_at: params.created_at,
      applied_at: params.created_at,
      restored_at: null,
      sha256_before: sha256Hex(params.original),
      sha256_after: sha256Hex(params.proposed),
      original_content: params.original,
      proposed_content: params.proposed,
      diff: createUnifiedDiff(params.original, params.proposed, identifier),
    };
    this.entries.set(params.incident_id, entry);
  }

  list(site?: string): VaultEntry[] {
    const all = Array.from(this.entries.values());
    const filtered = site ? all.filter((e) => e.site === site) : all;
    return filtered.sort((a, b) => b.created_at.localeCompare(a.created_at));
  }

  get(incidentId: string): VaultEntry | undefined {
    return this.entries.get(incidentId);
  }

  markRestored(incidentId: string): VaultEntry | undefined {
    const entry = this.entries.get(incidentId);
    if (!entry) return undefined;
    entry.restored_at = nowIso();
    return entry;
  }
}
