import assert from 'node:assert/strict';
import test from 'node:test';
import { createVault, isVaultEnvelope, openVault, sealVault } from './vault.mjs';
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
