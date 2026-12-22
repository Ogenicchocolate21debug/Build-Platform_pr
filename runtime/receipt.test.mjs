import test from 'node:test';
import assert from 'node:assert/strict';
import { seal, verify, consume, digest } from './receipt.mjs';
test('independent consumer verifies transport', () => {
  const producer = seal({ correlation_id: 'public-demo', value: 42 });
  const result = consume(JSON.parse(JSON.stringify(producer)), 'public-demo');
  assert.equal(verify(result), true);
  assert.equal(result.payload.source_digest, producer.sha256);
});
test('reject tampered payload', () => {
  const record = seal({ correlation_id: 'public-demo', value: 42 });
  record.payload.value = 43;
  assert.equal(verify(record), false);
  assert.throws(() => consume(record, 'public-demo'), /invalid source digest/);
});
test('reject malformed digest', () => {
  for (const sha256 of ['', 'x'.repeat(64), null]) assert.equal(verify({ payload: {}, sha256 }), false);
});
test('reject wrong correlation', () => {
  assert.throws(() => consume(seal({ correlation_id: 'a' }), 'b'), /correlation mismatch/);
});
test('seal copies input and hashes exact JSON bytes', () => {
  const input = { correlation_id: 'public-demo', value: 42 };
  const record = seal(input);
  input.value = 0;
  assert.equal(record.payload.value, 42);
  assert.equal(record.sha256, digest({ correlation_id: 'public-demo', value: 42 }));
});
test('reject JSON serialization to a non-object', () => {
  assert.throws(() => seal({ toJSON: () => null }), /JSON object required/);
});
