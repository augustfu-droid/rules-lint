/**
 * Exact UTF-8 byte measurement and offline estimated token bloat grading (bytes / 3.7).
 */

export function estimateTokensOffline(bytes) {
  if (!bytes || bytes <= 0) return 0;
  return Math.ceil(bytes / 3.7);
}

export function gradeRuleBloat(estTokens) {
  if (estTokens >= 6000) return 'RED';
  if (estTokens >= 2500) return 'YELLOW';
  return 'GREEN';
}

export function estimate20TurnOverhead(estTokens) {
  const tiers = [
    { model: 'Claude Sonnet 4.5', inputPer1M: 3.0 },
    { model: 'GPT-5 / Frontier', inputPer1M: 2.5 },
    { model: 'Gemini Flash', inputPer1M: 0.3 },
  ];
  const turns = 20;
  return tiers.map((t) => ({
    model: t.model,
    uncachedUsd: Number(((estTokens * turns * t.inputPer1M) / 1_000_000).toFixed(4)),
    cached90Usd: Number(((estTokens * (1 + (turns - 1) * 0.1) * t.inputPer1M) / 1_000_000).toFixed(4)),
  }));
}

export function analyzeRuleBloat(files) {
  const perFile = files.map((f) => {
    const bytes = typeof f.bytes === 'number' ? f.bytes : Buffer.byteLength(f.content || '', 'utf8');
    const estimatedTokens = estimateTokensOffline(bytes);
    return {
      path: f.path,
      bytes,
      estimatedTokens,
      grade: gradeRuleBloat(estimatedTokens),
      lines: (f.content || '').split(/\r?\n/).length,
    };
  });
  perFile.sort((a, b) => b.bytes - a.bytes);
  const totalBytes = perFile.reduce((s, f) => s + f.bytes, 0);
  const totalEstimatedTokens = perFile.reduce((s, f) => s + f.estimatedTokens, 0);
  return {
    perFile,
    totalBytes,
    totalEstimatedTokens,
    overallGrade: gradeRuleBloat(totalEstimatedTokens),
    pctOf200k: Number(((totalEstimatedTokens / 200000) * 100).toFixed(2)),
    cost20Turns: estimate20TurnOverhead(totalEstimatedTokens),
  };
}
