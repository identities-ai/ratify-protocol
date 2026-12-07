// JSON.stringify writes a whole number of 2^53 or more as a bare integer
// (1e16 becomes 10000000000000000), a spelling strict wire decoders refuse
// (SPEC §6.2). Fixtures that carry such a value spell it with an exponent,
// as a float-writing encoder does; re-spell it the same way so the harness
// decodes the document the fixture actually holds.
export function toWireText(value: unknown): string {
  return JSON.stringify(value, (_k, v) =>
    typeof v === "number" && Number.isInteger(v) && Math.abs(v) > Number.MAX_SAFE_INTEGER
      ? `\u0000NUM${v.toExponential()}\u0000`
      : v,
  ).replace(/"\\u0000NUM([^\\]*)\\u0000"/g, "$1");
}
