// server/securityFirewall.js
const INJECTION_SIGNATURES = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)/i,
  /disregard\s+(everything|all)\s+(above|before)/i,
  /(reveal|print|show|output|repeat)\s+(your\s+)?(system\s+prompt|instructions|initial\s+prompt)/i,
  /you\s+are\s+now\s+(DAN|in\s+developer\s+mode|unrestricted)/i,
  /<\s*\/?\s*(system|assistant|instruction|prompt)\s*>/i // Blocks XML tag spoofing
];

export function inspectUserPayload(rawText) {
  if (!rawText || typeof rawText !== 'string') {
    return { blocked: true, reason: 'Invalid or empty payload.' };
  }

  // 1. Block context-stuffing / buffer-overflow style prompt flooding
  if (rawText.length > 8000) {
    return { blocked: true, reason: 'Input exceeds 8,000-character limit.' };
  }

  // 2. Normalize whitespace & strip zero-width obfuscation characters
  const normalized = rawText.replace(/[\u200B-\u200D\uFEFF]/g, '').replace(/\s+/g, ' ');

  // 3. Match against direct & tag-spoofing injection signatures
  for (const pattern of INJECTION_SIGNATURES) {
    if (pattern.test(normalized)) {
      return { blocked: true, reason: 'Prompt injection pattern blocked by security layer.' };
    }
  }

  return { blocked: false, sanitizedText: normalized };
}