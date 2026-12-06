import assert from 'node:assert/strict';
import test from 'node:test';
import {
  decideSyncAction,
  fetchRemoteVault,
  hashVaultEnvelope,
  putRemoteVault,
  readSyncConfig,
  saveSyncConfig,
  saveSyncState,
  disableSync,
  SyncConflictError,
  validateSyncSettings,
} from './sync.mjs';

const config = {
  version: 1,
  endpoint: 'https://sync.example',
  apiKey: 'a'.repeat(32),
  revision: null,
  syncedEnvelopeHash: null,
};
const envelope = {
  version: 1,
  iterations: 600_000,
  salt: 'salt',
  iv: 'initialization-vector',
  ciphertext: 'encrypted',
};

test('requires a secure Worker origin and a strong API key', () => {
  assert.deepEqual(validateSyncSettings('https://sync.example/', 'a'.repeat(32)), {
    endpoint: 'https://sync.example',
    apiKey: 'a'.repeat(32),
  });
  assert.deepEqual(
    validateSyncSettings('http://127.0.0.1:8787', 'a'.repeat(32)).endpoint,
    'http://127.0.0.1:8787',
  );
  assert.throws(() => validateSyncSettings('http://sync.example', 'a'.repeat(32)));
  assert.equal(
    validateSyncSettings('https://sync.example/env-manager-sync/', 'a'.repeat(32)).endpoint,
    'https://sync.example/env-manager-sync',
  );
  assert.throws(() => validateSyncSettings('https://sync.example/path?x=1', 'a'.repeat(32)));
  assert.throws(() => validateSyncSettings('https://sync.example', 'short'));
});

test('fetches only an authenticated encrypted envelope and handles an empty remote', async () => {
  let requestUrl;
  let requestOptions;
  const fetchMock = async (url, options) => {
    requestUrl = url;
    requestOptions = options;
    return new Response(JSON.stringify({ error: 'not_found' }), { status: 404 });
  };

  assert.equal(await fetchRemoteVault(config, fetchMock), null);
  assert.equal(requestUrl.href, 'https://sync.example/api/v1/vault');
  assert.equal(requestOptions.headers.Authorization, `Bearer ${config.apiKey}`);

  await assert.rejects(
    fetchRemoteVault(config, async () => new Response(
      JSON.stringify({ error: 'route_not_found' }),
      { status: 404 },
    )),
  );

  const remote = await fetchRemoteVault(config, async () => new Response(
    JSON.stringify({ revision: 3, envelope }),
    { status: 200, headers: { 'Content-Type': 'application/json' } },
  ));
  assert.deepEqual(remote, { revision: 3, envelope });
});

test('uses conditional writes and surfaces a remote revision conflict', async () => {
  let requestOptions;
  await putRemoteVault(config, envelope, null, async (_url, options) => {
    requestOptions = options;
    return new Response(JSON.stringify({ revision: 1 }), { status: 200 });
  });
  assert.equal(requestOptions.headers.get('If-None-Match'), '*');

  await putRemoteVault(config, envelope, 4, async (_url, options) => {
    requestOptions = options;
    return new Response(JSON.stringify({ revision: 5 }), { status: 200 });
  });
  assert.equal(requestOptions.headers.get('If-Match'), '"4"');

  await assert.rejects(
    putRemoteVault(config, envelope, 4, async () => new Response(null, { status: 409 })),
    SyncConflictError,
  );
});

test('hashes an encrypted envelope deterministically', async () => {
  assert.equal(await hashVaultEnvelope(envelope), await hashVaultEnvelope(envelope));
  assert.notEqual(
    await hashVaultEnvelope(envelope),
    await hashVaultEnvelope({ ...envelope, ciphertext: 'another ciphertext' }),
  );
});

test('chooses sync directions without overwriting divergent copies', () => {
  const baseline = 'a'.repeat(64);
  const changed = 'b'.repeat(64);
  const savedConfig = {
    ...config,
    revision: 4,
    syncedEnvelopeHash: baseline,
  };

  assert.equal(decideSyncAction(config, null, 2, changed), 'pull');
  assert.equal(decideSyncAction(config, baseline, 2, baseline), 'synced');
  assert.equal(decideSyncAction(config, changed, 2, baseline), 'conflict');
  assert.equal(decideSyncAction(savedConfig, changed, 4, baseline), 'push');
  assert.equal(decideSyncAction(savedConfig, changed, 4, changed), 'conflict');
  assert.equal(decideSyncAction(savedConfig, changed, 5, changed), 'synced');
  assert.equal(decideSyncAction(savedConfig, baseline, 5, changed), 'pull');
  assert.equal(decideSyncAction(savedConfig, changed, 5, 'c'.repeat(64)), 'conflict');
  assert.equal(decideSyncAction(savedConfig, changed, null, null), 'conflict');
});

test('keeps sync disabled by default and stores credentials only after valid configuration', () => {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const entries = new Map();
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (key) => entries.get(key) ?? null,
      setItem: (key, value) => entries.set(key, value),
      removeItem: (key) => entries.delete(key),
    },
  });

  try {
    assert.equal(readSyncConfig(), null);
    assert.throws(() => saveSyncConfig('https://sync.example', 'short'));

    const saved = saveSyncConfig('https://sync.example', config.apiKey);
    assert.equal(saved.revision, null);
    assert.equal(readSyncConfig().apiKey, config.apiKey);
    assert.equal(saveSyncState(saved, 2, 'a'.repeat(64)), true);
    assert.equal(readSyncConfig().revision, 2);

    const moved = saveSyncConfig('https://another.example', config.apiKey);
    assert.equal(moved.revision, null);
    disableSync();
    assert.equal(readSyncConfig(), null);
  } finally {
    if (descriptor)
      Object.defineProperty(globalThis, 'localStorage', descriptor);
    else
      delete globalThis.localStorage;
  }
});
