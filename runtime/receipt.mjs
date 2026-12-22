import { createHash, timingSafeEqual } from 'node:crypto';
export function digest(value) {
  const json = JSON.stringify(value);
  if (typeof json !== 'string') throw new TypeError('JSON value required');
  return createHash('sha256').update(json, 'utf8').digest('hex');
}
export function seal(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new TypeError('object payload required');
  // Snapshot the JSON data so later mutations cannot alter a sealed record.
  const copy = JSON.parse(JSON.stringify(payload));
  if (!copy || typeof copy !== 'object' || Array.isArray(copy)) throw new TypeError('JSON object required');
  return { payload: copy, sha256: digest(copy) };
}
export function verify(record) {
  if (!record || !record.payload || typeof record.payload !== 'object' || Array.isArray(record.payload) || typeof record.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(record.sha256)) return false;
  try {
    return timingSafeEqual(Buffer.from(digest(record.payload), 'hex'), Buffer.from(record.sha256, 'hex'));
  } catch { return false; }
}
export function consume(record, correlationId) {
  if (!verify(record)) throw new Error('invalid source digest');
  if (typeof correlationId !== 'string' || !correlationId || record.payload.correlation_id !== correlationId) throw new Error('correlation mismatch');
  return seal({ correlation_id: correlationId, source_digest: record.sha256, outcome: 'verified' });
}
