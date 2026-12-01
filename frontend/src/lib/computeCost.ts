// Mirror of the gateway's `compute_cost` (rust/dataplane/core/src/metering.rs):
// every count is floored at 0 first, the subsets are clamped into their whole
// (cached and cache-write tokens into the prompt, reasoning tokens into the
// completion), a missing price bills 0 for that side, and each token kind
// bills at its own price when the model entry names one — else cached tokens
// at `cacheRatio` of the input price, cache writes at the input price and
// reasoning tokens at the output price. Prices are per 1M tokens, in the
// deployment's `runtime.currency`. Keeping the arithmetic here identical is
// what makes the Playground's ≈ figure the gateway's own formula rather than
// a diverging approximation.
export function computeCost(opts: {
  inputPrice: number | null;
  outputPrice: number | null;
  cacheRatio: number;
  cachedInputPrice?: number | null;
  cacheWritePrice?: number | null;
  reasoningOutputPrice?: number | null;
  tokensIn: number;
  tokensOut: number;
  cachedTokens: number;
  cacheWriteTokens?: number;
  reasoningTokens?: number;
}): number {
  const inPrice = opts.inputPrice ?? 0;
  const outPrice = opts.outputPrice ?? 0;
  const tokensIn = Math.max(0, opts.tokensIn);
  const tokensOut = Math.max(0, opts.tokensOut);
  const cached = Math.min(Math.max(0, opts.cachedTokens), tokensIn);
  const cacheWrite = Math.min(Math.max(0, opts.cacheWriteTokens ?? 0), tokensIn - cached);
  const reasoning = Math.min(Math.max(0, opts.reasoningTokens ?? 0), tokensOut);
  const billableIn = tokensIn - cached - cacheWrite;
  const billableOut = tokensOut - reasoning;
  const cachedPrice = opts.cachedInputPrice ?? inPrice * opts.cacheRatio;
  const cacheWritePrice = opts.cacheWritePrice ?? inPrice;
  const reasoningPrice = opts.reasoningOutputPrice ?? outPrice;
  return (
    (billableIn / 1e6) * inPrice +
    (cached / 1e6) * cachedPrice +
    (cacheWrite / 1e6) * cacheWritePrice +
    (billableOut / 1e6) * outPrice +
    (reasoning / 1e6) * reasoningPrice
  );
}
