import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createEnvVault,
  createInitialVaultData,
  mergeVaultTemplate,
  migrateVaultData,
  uniqueAlias,
} from './vault-data.mjs';

test('migrates the single-template vault without losing values or custom entries', () => {
  const template = '# Alias: Default\n# Database password\nDB_PASSWORD=\nNEW_SETTING=default\n';
  const legacy = {
    settings: { DB_PASSWORD: 'kept-secret', REMOVED_SETTING: 'preserved-value' },
    custom: [{ id: 'custom-1', key: 'EXTRA', value: 'extra-value' }],
  };

  const migrated = migrateVaultData(legacy, template);
  const vault = migrated.vaults[0];

  assert.equal(vault.alias, 'Default');
  assert.equal(vault.settings.DB_PASSWORD, 'kept-secret');
  assert.equal(vault.settings.NEW_SETTING, 'default');
  assert.deepEqual(
    vault.custom.map(({ key, value }) => [key, value]),
    [['EXTRA', 'extra-value'], ['REMOVED_SETTING', 'preserved-value']],
  );
  assert.equal(migrated.activeVaultId, vault.id);
});

test('keeps imported template data independent and refreshes the built-in template', () => {
  const builtIn = createInitialVaultData('# Alias: Default\nDEFAULT_KEY=old\n');
  builtIn.vaults[0].settings.DEFAULT_KEY = 'saved-value';
  const imported = createEnvVault(
    '# Alias: Staging\n# Staging-only key\nSTAGING_KEY=staging-default\n',
    'Staging',
    'staging.env.example',
  );
  imported.settings.STAGING_KEY = 'staging-secret';
  builtIn.vaults.push(imported);
  builtIn.activeVaultId = imported.id;

  const migrated = migrateVaultData(
    builtIn,
    '# Alias: Default\nDEFAULT_KEY=new\nADDED_KEY=default\n',
  );

  assert.equal(migrated.activeVaultId, imported.id);
  assert.equal(migrated.vaults[0].settings.DEFAULT_KEY, 'saved-value');
  assert.equal(migrated.vaults[0].settings.ADDED_KEY, 'default');
  assert.equal(migrated.vaults[1].settings.STAGING_KEY, 'staging-secret');
  assert.equal(migrated.vaults[1].template, imported.template);
  assert.match(migrated.vaults[1].template, /Staging-only key/);
});

test('creates a unique alias for duplicate template metadata', () => {
  const first = createEnvVault('FIRST=value\n', 'Production', 'first.env.example');
  const second = createEnvVault('SECOND=value\n', 'Production', 'second.env.example');

  assert.equal(uniqueAlias('production', [first, second]), 'production (2)');
  assert.equal(uniqueAlias('Test', [first]), 'Test');
});

test('updates a template while preserving values and moving removed variables to custom entries', () => {
  const vault = createEnvVault('KEEP=default\nREMOVE=old\n', 'Staging', 'staging.example');
  vault.settings.KEEP = 'saved';
  vault.settings.REMOVE = 'keep this';

  const updated = mergeVaultTemplate(vault, 'KEEP=new-default\nADD=new\n');

  assert.equal(updated.settings.KEEP, 'saved');
  assert.equal(updated.settings.ADD, 'new');
  assert.equal(updated.settings.REMOVE, undefined);
  assert.deepEqual(
    updated.custom.map(({ key, value }) => [key, value]),
    [['REMOVE', 'keep this']],
  );
  assert.equal(updated.template, 'KEEP=new-default\nADD=new\n');
});

test('keeps the save counter through a migration and adds none when there was none', () => {
  const template = '# Alias: Default\nDB_PASSWORD=\n';
  const legacy = { settings: {}, custom: [] };

  assert.equal('counter' in migrateVaultData(legacy, template), false);
  assert.equal(migrateVaultData({ ...legacy, counter: 4 }, template).counter, 4);

  const current = createInitialVaultData(template);
  assert.equal('counter' in migrateVaultData(current, template), false);
  assert.equal(migrateVaultData({ ...current, counter: 9 }, template).counter, 9);
});
