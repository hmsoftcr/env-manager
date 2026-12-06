import assert from 'node:assert/strict';
import test from 'node:test';
import worker, { VaultStore } from './index.mjs';

const API_KEY = 'sync-api-key-for-tests-'.padEnd(32, 'x');
const ORIGIN = 'http://127.0.0.1:8765';
const envelope = {
  version: 1,
  iterations: 600_000,
  salt: 'salt',
  iv: 'initialization-vector',
  ciphertext: 'only-ciphertext',
};

class MemoryStorage {
  values = new Map();

  async get(key) {
    return this.values.get(key);
  }

  async put(key, value) {
    this.values.set(key, value);
  }

  async transaction(callback) {
    return callback(this);
  }
}

function makeEnv() {
  const state = { storage: new MemoryStorage() };
  const store = new VaultStore(state);
  return {
    SYNC_API_KEY: API_KEY,
    ALLOWED_ORIGINS: ORIGIN,
    VAULT_STORE: {
      idFromName: () => 'vault-id',
      get: () => ({ fetch: (request) => store.fetch(request) }),
    },
  };
}

function request(method, headers = {}, body) {
  return new Request('https://worker.example/api/v1/vault', {
    method,
    headers: {
      Origin: ORIGIN,
      Authorization: `Bearer ${API_KEY}`,
      ...headers,
    },
    body,
  });
}

test('stores encrypted vaults and requires revision-matched writes', async () => {
  const env = makeEnv();
  const putResponse = await worker.fetch(request(
    'PUT',
    { 'If-None-Match': '*' },
    JSON.stringify(envelope),
  ), env);
  assert.equal(putResponse.status, 200);
  assert.deepEqual(await putResponse.json(), { revision: 1 });
  assert.equal(putResponse.headers.get('Access-Control-Allow-Origin'), ORIGIN);

  const getResponse = await worker.fetch(request('GET'), env);
  assert.deepEqual(await getResponse.json(), { revision: 1, envelope });

  const staleWrite = await worker.fetch(request(
    'PUT',
    { 'If-Match': '"2"' },
    JSON.stringify(envelope),
  ), env);
  assert.equal(staleWrite.status, 409);

  const updated = await worker.fetch(request(
    'PUT',
    { 'If-Match': '"1"' },
    JSON.stringify({ ...envelope, ciphertext: 'new-ciphertext' }),
  ), env);
  assert.deepEqual(await updated.json(), { revision: 2 });
});

test('rejects unauthorized requests and unapproved browser origins', async () => {
  const env = makeEnv();
  const unauthorized = await worker.fetch(new Request(
    'https://worker.example/api/v1/vault',
    { headers: { Origin: ORIGIN, Authorization: 'Bearer wrong-key' } },
  ), env);
  assert.equal(unauthorized.status, 401);

  const unapproved = await worker.fetch(new Request(
    'https://worker.example/api/v1/vault',
    { headers: { Origin: 'https://attacker.example' } },
  ), env);
  assert.equal(unapproved.status, 403);
});

test('rejects malformed envelopes and unconditional writes', async () => {
  const env = makeEnv();
  const noCondition = await worker.fetch(request('PUT', {}, JSON.stringify(envelope)), env);
  assert.equal(noCondition.status, 428);

  const malformed = await worker.fetch(request(
    'PUT',
    { 'If-None-Match': '*' },
    JSON.stringify({ ...envelope, ciphertext: undefined }),
  ), env);
  assert.equal(malformed.status, 400);

  const tooLarge = await worker.fetch(request(
    'PUT',
    {
      'If-None-Match': '*',
      'Content-Length': String(7 * 1024 * 1024 + 1),
    },
    JSON.stringify(envelope),
  ), env);
  assert.equal(tooLarge.status, 400);
});

test('requires a valid key before serving a vault', async () => {
  const env = makeEnv();
  env.SYNC_API_KEY = 'too-short';
  const response = await worker.fetch(request('GET'), env);
  assert.equal(response.status, 503);
});

test('serves the API under an optional base path only', async () => {
  const env = { ...makeEnv(), BASE_PATH: '/env-manager-sync' };
  const headers = { Origin: ORIGIN, Authorization: `Bearer ${API_KEY}` };
  const prefixed = await worker.fetch(new Request(
    'https://worker.example/env-manager-sync/api/v1/vault',
    { headers },
  ), env);
  assert.equal(prefixed.status, 404);
  assert.deepEqual(await prefixed.json(), { error: 'not_found' });

  const bare = await worker.fetch(new Request('https://worker.example/api/v1/vault', { headers }), env);
  assert.equal(bare.status, 404);
  assert.deepEqual(await bare.json(), { error: 'route_not_found' });
});
