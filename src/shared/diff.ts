import crypto from "node:crypto";

export function sha256Hex(content: string): string {
  return crypto.createHash("sha256").update(content, "utf8").digest("hex");
}

interface DiffOp {
  type: "equal" | "delete" | "insert";
  line: string;
  oldLineNo?: number;
  newLineNo?: number;
}

/**
 * Computes a standard Unified Diff (`diff -u`) between two UTF-8 strings.
 * Falls back to a compact head/tail summary if total lines exceed maxMatrixLines.
 */
export function createUnifiedDiff(
  oldText: string,
  newText: string,
  oldLabel = "a/remote",
  newLabel = "b/proposed",
  contextLines = 3
): { identical: boolean; diff: string; added: number; removed: number } {
  const normOld = oldText.replace(/\r\n/g, "\n");
  const normNew = newText.replace(/\r\n/g, "\n");

  if (normOld === normNew) {
    return { identical: true, diff: "", added: 0, removed: 0 };
  }

  const a = normOld === "" ? [] : normOld.split("\n");
  const b = normNew === "" ? [] : normNew.split("\n");
  // Drop trailing empty element if file ended with newline to match standard diff
  if (a.length > 0 && a[a.length - 1] === "") a.pop();
  if (b.length > 0 && b[b.length - 1] === "") b.pop();

  // Trim common prefix and suffix first so even large files with localized edits diff instantaneously
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) {
    start++;
  }
  let endA = a.length - 1;
  let endB = b.length - 1;
  while (endA >= start && endB >= start && a[endA] === b[endB]) {
    endA--;
    endB--;
  }

  const midA = a.slice(start, endA + 1);
  const midB = b.slice(start, endB + 1);

  const ops: DiffOp[] = [];
  for (let idx = 0; idx < start; idx++) {
    ops.push({ type: "equal", line: a[idx], oldLineNo: idx + 1, newLineNo: idx + 1 });
  }

  const m = midA.length;
  const n = midB.length;

  if (m * n <= 1_200_000) {
    // Exact Myers/LCS DP on trimmed middle region
    const dp = new Uint32Array((m + 1) * (n + 1));
    const width = n + 1;
    for (let i = m - 1; i >= 0; i--) {
      for (let j = n - 1; j >= 0; j--) {
        if (midA[i] === midB[j]) {
          dp[i * width + j] = dp[(i + 1) * width + (j + 1)] + 1;
        } else {
          const down = dp[(i + 1) * width + j];
          const right = dp[i * width + (j + 1)];
          dp[i * width + j] = down >= right ? down : right;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midA[i] === midB[j]) {
        ops.push({
          type: "equal",
          line: midA[i],
          oldLineNo: start + i + 1,
          newLineNo: start + j + 1
        });
        i++;
        j++;
      } else if (dp[(i + 1) * width + j] >= dp[i * width + (j + 1)]) {
        ops.push({ type: "delete", line: midA[i], oldLineNo: start + i + 1 });
        i++;
      } else {
        ops.push({ type: "insert", line: midB[j], newLineNo: start + j + 1 });
        j++;
      }
    }
    while (i < m) {
      ops.push({ type: "delete", line: midA[i], oldLineNo: start + i + 1 });
      i++;
    }
    while (j < n) {
      ops.push({ type: "insert", line: midB[j], newLineNo: start + j + 1 });
      j++;
    }
  } else {
    // Fallback block replacement for massive diverged files
    for (let i = 0; i < m; i++) {
      ops.push({ type: "delete", line: midA[i], oldLineNo: start + i + 1 });
    }
    for (let j = 0; j < n; j++) {
      ops.push({ type: "insert", line: midB[j], newLineNo: start + j + 1 });
    }
  }

  for (let offset = 0; endA + 1 + offset < a.length; offset++) {
    ops.push({
      type: "equal",
      line: a[endA + 1 + offset],
      oldLineNo: endA + 2 + offset,
      newLineNo: endB + 2 + offset
    });
  }

  let added = 0;
  let removed = 0;
  const changeIndices: number[] = [];
  ops.forEach((op, idx) => {
    if (op.type === "insert") {
      added++;
      changeIndices.push(idx);
    } else if (op.type === "delete") {
      removed++;
      changeIndices.push(idx);
    }
  });

  if (changeIndices.length === 0) {
    return { identical: true, diff: "", added: 0, removed: 0 };
  }

  // Group into unified hunks with `contextLines`
  const hunks: Array<{ startIdx: number; endIdx: number }> = [];
  for (const idx of changeIndices) {
    const s = Math.max(0, idx - contextLines);
    const e = Math.min(ops.length - 1, idx + contextLines);
    const prev = hunks[hunks.length - 1];
    if (prev && s <= prev.endIdx + 1) {
      prev.endIdx = Math.max(prev.endIdx, e);
    } else {
      hunks.push({ startIdx: s, endIdx: e });
    }
  }

  const out: string[] = [`--- ${oldLabel}`, `+++ ${newLabel}`];
  for (const h of hunks) {
    const slice = ops.slice(h.startIdx, h.endIdx + 1);
    const oldCount = slice.filter((o) => o.type !== "insert").length;
    const newCount = slice.filter((o) => o.type !== "delete").length;
    const firstOld = slice.find((o) => o.oldLineNo !== undefined)?.oldLineNo ?? 1;
    const firstNew = slice.find((o) => o.newLineNo !== undefined)?.newLineNo ?? 1;

    out.push(`@@ -${oldCount === 0 ? 0 : firstOld},${oldCount} +${newCount === 0 ? 0 : firstNew},${newCount} @@`);
    for (const op of slice) {
      const prefix = op.type === "equal" ? " " : op.type === "delete" ? "-" : "+";
      out.push(`${prefix}${op.line}`);
    }
  }

  return {
    identical: false,
    diff: out.join("\n"),
    added,
    removed
  };
}
