import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createVault,
  dataCounter,
  isAcceptablePassword,
  isVaultEnvelope,
  openVault,
  raiseCounterFloor,
  readCounterFloor,
  readPreviousEnvelope,
  RollbackError,
  sealVault,
  stashPreviousEnvelope,
} from './vault.mjs';
import { createEnvVault, createInitialVaultData } from './vault-data.mjs';

const sampleData = {
  settings: {
    DATABASE_PASSWORD: 'do-not-store-this-in-plaintext',
  },
  custom: [],
};

test('stores only authenticated ciphertext and opens it with the password', async () => {
  const created = await createVault(sampleData, 'a-long-test-password');
  const serialized = JSON.stringify(created.envelope);
  assert.doesNotMatch(serialized, /do-not-store-this-in-plaintext/);

  const opened = await openVault(created.envelope, 'a-long-test-password');
  assert.deepEqual(opened.data, sampleData);
});

test('rejects a wrong password and modified ciphertext', async () => {
  const created = await createVault(sampleData, 'a-long-test-password');
  await assert.rejects(openVault(created.envelope, 'wrong-password'));

  const tampered = {
    ...created.envelope,
    ciphertext: `${created.envelope.ciphertext.slice(0, -2)}AA`,
  };
  await assert.rejects(openVault(tampered, 'a-long-test-password'));
});

test('rejects malformed backup envelopes before attempting decryption', async () => {
  assert.equal(isVaultEnvelope(null), false);
  assert.equal(isVaultEnvelope({ version: 1 }), false);
  await assert.rejects(openVault({}, 'a-long-test-password'), /Invalid vault format/);
});

test('seals edits without storing a plaintext password', async () => {
  const created = await createVault(sampleData, 'a-long-test-password');
  const changedData = {
    settings: { ...sampleData.settings, SMTP_PASSWORD: 'new-secret' },
    custom: [],
  };
  const updated = await sealVault(changedData, created.key, created.envelope);

  assert.notEqual(updated.iv, created.envelope.iv);
  assert.deepEqual((await openVault(updated, 'a-long-test-password')).data, changedData);
});

test('encrypts the full multi-template collection in one envelope', async () => {
  const data = createInitialVaultData('# Alias: Main\nMAIN_SECRET=main-value\n');
  const secondary = createEnvVault(
    '# Alias: Test\nTEST_SECRET=test-value\n',
    'Test',
    'test.env.example',
  );
  data.vaults.push(secondary);
  data.activeVaultId = secondary.id;

  const created = await createVault(data, 'a-long-test-password');
  assert.doesNotMatch(JSON.stringify(created.envelope), /main-value|test-value/);
  assert.deepEqual(
    (await openVault(created.envelope, 'a-long-test-password')).data,
    data,
  );
});

function installLocalStorage() {
  const items = new Map();
  globalThis.localStorage = {
    getItem: (key) => items.get(key) ?? null,
    setItem: (key, value) => items.set(key, String(value)),
    removeItem: (key) => items.delete(key),
  };
}

test('enforces the minimum password length when a vault is created', async () => {
  assert.equal(isAcceptablePassword('x'.repeat(11)), false);
  assert.equal(isAcceptablePassword('x'.repeat(12)), true);
  // Counted as characters, not UTF-16 units: twelve emoji are twelve characters.
  assert.equal(isAcceptablePassword('😀'.repeat(12)), true);
  assert.equal(isAcceptablePassword('😀'.repeat(11)), false);
  // Counted after normalization: full-width letters fold to the same length.
  assert.equal(isAcceptablePassword('ＡＢＣＤＥＦＧＨＩＪＫ'), false);

  await assert.rejects(createVault(sampleData, 'short-pass'), /at least 12/);
  await createVault(sampleData, 'twelve-chars');
});

test('gives the same key for a password however its characters were composed', async () => {
  const composed = 'contraseña-segura-é';
  const decomposed = composed.normalize('NFD');
  assert.notEqual(composed, decomposed);

  const created = await createVault(sampleData, decomposed);
  assert.deepEqual((await openVault(created.envelope, composed)).data, sampleData);
  assert.deepEqual((await openVault(created.envelope, decomposed)).data, sampleData);

  const fullWidth = await createVault(sampleData, 'Ｐａｓｓｗｏｒｄ-12345');
  assert.deepEqual((await openVault(fullWidth.envelope, 'Password-12345')).data, sampleData);
});

test('still opens vaults made before passwords were normalized', async () => {
  const composed = 'contraseña-segura-é';
  const decomposed = composed.normalize('NFD');

  // The old format derived the key from the raw password text.
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(decomposed),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600_000 },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('env-manager:v1') },
    key,
    new TextEncoder().encode(JSON.stringify(sampleData)),
  );
  const legacy = {
    version: 1,
    iterations: 600_000,
    salt: Buffer.from(salt).toString('base64'),
    iv: Buffer.from(iv).toString('base64'),
    ciphertext: Buffer.from(ciphertext).toString('base64'),
  };

  assert.deepEqual((await openVault(legacy, decomposed)).data, sampleData);
  await assert.rejects(openVault(legacy, 'another-long-password'));
});

test('keeps a save counter inside the encrypted data and refuses an older one', async () => {
  assert.equal(dataCounter({ settings: {}, custom: [] }), 0);
  assert.equal(dataCounter({ settings: {}, custom: [], counter: 7 }), 7);

  const password = 'a-long-test-password';
  const created = await createVault({ ...sampleData, counter: 5 }, password);
  assert.doesNotMatch(JSON.stringify(created.envelope), /counter/);

  assert.equal((await openVault(created.envelope, password, 5)).data.counter, 5);
  assert.equal((await openVault(created.envelope, password, 0)).data.counter, 5);
  await assert.rejects(openVault(created.envelope, password, 6), RollbackError);

  // A vault saved before counters existed counts as 0.
  const old = await createVault(sampleData, password);
  await openVault(old.envelope, password, 0);
  await assert.rejects(openVault(old.envelope, password, 1), RollbackError);

  // A wrong password is still a plain failure, not a rollback.
  await assert.rejects(
    openVault(created.envelope, 'not-the-password', 6),
    (error) => !(error instanceof RollbackError),
  );
});

test('rejects a counter that is not a non-negative integer', async () => {
  const password = 'a-long-test-password';
  for (const counter of [-1, 1.5, '3', null]) {
    const created = await createVault({ ...sampleData, counter }, password);
    await assert.rejects(openVault(created.envelope, password), /Invalid vault data/);
  }
});

test('remembers the highest counter seen and the copy a sync replaced', async () => {
  installLocalStorage();
  assert.equal(readCounterFloor(), 0);
  raiseCounterFloor(4);
  raiseCounterFloor(2);
  assert.equal(readCounterFloor(), 4);
  raiseCounterFloor(9);
  assert.equal(readCounterFloor(), 9);

  assert.equal(readPreviousEnvelope(), null);
  const created = await createVault(sampleData, 'a-long-test-password');
  stashPreviousEnvelope(null);
  assert.equal(readPreviousEnvelope(), null);
  stashPreviousEnvelope(created.envelope);
  assert.deepEqual(readPreviousEnvelope(), created.envelope);
  localStorage.setItem('env-manager-vault-previous-v1', '{not json');
  assert.equal(readPreviousEnvelope(), null);
});
