/** Two decimals from a cent up; below that, enough decimals to show the
 * first two significant digits. A per-request cost is often a fraction of a
 * cent, and "0.00" would read as free. */
export function formatMoney(symbol: string, n: number): string {
  const abs = Math.abs(n);
  const sign = n < 0 ? "-" : "";
  if (abs === 0) return symbol + "0.00";
  if (abs >= 0.01) return sign + symbol + abs.toFixed(2);
  if (abs < 0.000001) return `${sign}<${symbol}0.000001`;
  const decimals = Math.ceil(-Math.log10(abs)) + 1;
  return sign + symbol + abs.toFixed(decimals).replace(/0+$/, "");
}
