// The parent page publishes one report for each public ledger. Both the dialog
// footer and the sandboxed room use the same rules for displaying its result.
const fill = (tpl, vars) => tpl.replace(/\{(\w+)\}/g, (_, key) => vars[key]);

export function publishRoomLedger(ledger, rows, state) {
  const report = { ledger, rows, state };
  (window.__twLedgerReports ??= Object.create(null))[ledger] = report;
  document.dispatchEvent(new CustomEvent("tw:ledger", { detail: report }));
}

export function roomRecordStatus(report, seqs, labels) {
  if (!report || !Array.isArray(report.rows) || report.state === "pending") return { cls: "pending", text: labels.checking };
  if (report.state === "unavailable") return { cls: "warn", text: labels.ledgerUnavailable };

  const rows = seqs.map((seq) => report.rows.find((r) => r.seq === seq));
  const integrityBad = rows.filter((row) => row && (row.integrityOk === false || (row.integrityOk === undefined && row.ok === false))).length;
  if (integrityBad) return { cls: "fail", text: rows.length === 1 ? labels.changed : fill(labels.nChanged, { k: integrityBad, n: rows.length }) };
  const timingBad = rows.filter((row) => row && row.integrityOk === true && row.ok === false).length;
  if (timingBad) return { cls: "warn", text: labels.delayed || labels.ledgerPartial };
  if (report.state === "fail") return { cls: "fail", text: labels.ledgerInvalid };
  if (report.state === "warn") return { cls: "warn", text: labels.ledgerPartial };
  if (report.state !== "ok" || !rows.length || rows.some((row) => !row || row.ok !== true)) return { cls: "warn", text: labels.recordUnavailable };
  return {
    cls: "ok",
    text: rows.length === 1 ? labels.sealed : fill(labels.nSealed, { n: rows.length }),
    single: rows.length === 1 ? rows[0] : null,
  };
}

export function formatRecordNumbers(seqs) {
  if (!seqs.length) return "";
  const groups = [];
  let start = seqs[0];
  let end = start;
  for (const seq of seqs.slice(1)) {
    if (seq === end + 1) {
      end = seq;
    } else {
      groups.push(start === end ? String(start) : start + "–" + end);
      start = end = seq;
    }
  }
  groups.push(start === end ? String(start) : start + "–" + end);
  return groups.join(", ");
}
