// Types and pure helpers of the CSV export and import of reservations and host overrides (1.44 Phase 2, P2-19).
// The import READS the file on the server and answers the rows of a batch change (`batch`); the batch dialog (NetworkBatchModal) checks and applies it.
import type { BatchRequest } from "@/lib/networkBatch";

/** The kinds a CSV file can be imported for (the server holds the same list). */
export type CsvImportKind = "kea_reservation" | "dhcp_host" | "dns_host";
/** Exports only: the ISC assignments can be listed but not imported (OPNexus never writes ISC). */
export type CsvKind = CsvImportKind | "isc_staticmap";

/** What the server reads at most (a bigger file is refused before it is sent). */
export const CSV_MAX_BYTES = 256 * 1024;

/** Kinds whose file holds MAC addresses and device names: shown and requested only with `hosts.leases`. */
export const CSV_PERSONAL: readonly CsvKind[] = ["kea_reservation", "dhcp_host", "isc_staticmap"];

export const isPersonal = (kind: CsvKind): boolean => CSV_PERSONAL.includes(kind);

export interface CsvRowError { code: string; params: Record<string, string> }

export interface CsvRow {
  /** The line of the file the row starts on (the header is line 1). */
  line: number;
  verdict: "new" | "change" | "same" | "error";
  label: string;
  uuid: string | null;
  values: Record<string, string>;
  changes: { field: string; before: string | null; after: string | null }[];
  error: CsvRowError | null;
}

export interface CsvParse {
  kind: CsvKind;
  encoding: string;
  delimiter: string;
  columns: string[];
  rows: CsvRow[];
  counts: { rows: number; new: number; change: number; same: number; error: number };
  /** The rows to write, as the batch change takes them. null while a row has an error or nothing changes. */
  batch: BatchRequest | null;
  /** The line of the file of each row of `batch`. */
  lines: number[];
  can_preview: boolean;
}

/** The file as base64 (the server decides about the encoding, a byte order mark and the delimiter). */
export function bytesToBase64(bytes: Uint8Array): string {
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(text);
}

/** Why a file is not even sent: null = fine. */
export function fileProblem(size: number): "too_large" | "empty" | null {
  if (size === 0) return "empty";
  return size > CSV_MAX_BYTES ? "too_large" : null;
}

type Translate = (key: string, params?: Record<string, string>) => string;

/** The words for a problem of one line: the column is named with the name of the field, the value of the cell never. */
export function csvRowErrorText(t: Translate, error: CsvRowError): string {
  const column = error.params.column ?? "";
  const params = { ...error.params, column: column ? t(`network.field.${column}`) : "" };
  const key = `network.csv.rowError.${error.code}`;
  const text = t(key, params);
  return text === key ? t("network.csv.rowError.unknown", { code: error.code }) : text;
}

/** The lines (counted as the file counts them) of the rows that have an error, for one sentence above the table. */
export const errorLines = (rows: readonly CsvRow[], max = 8): string => {
  const lines = rows.filter((r) => r.verdict === "error").map((r) => r.line);
  return lines.slice(0, max).join(", ") + (lines.length > max ? " …" : "");
};
