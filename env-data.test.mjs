import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { buildEnvFile, parseAlias, parseTemplate } from './env-data.mjs';

const template = readFileSync(new URL('./env.example', import.meta.url), 'utf8');

test('parses all template settings, defaults, and their explanatory comments', () => {
  const settings = parseTemplate(template);
  const byKey = new Map(settings.map((setting) => [setting.key, setting]));
  const assignmentCount = template.split(/\r?\n/).filter((line) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(line)).length;

  assert.equal(settings.length, assignmentCount);
  assert.ok(settings.every((setting) => setting.help.length > 0));
  assert.match(byKey.get('DATABASE_PASSWORD').help, /Password for the database account/);
  assert.equal(byKey.get('EMAIL_PROVIDER').defaultValue, 'smtp');
  assert.match(byKey.get('SMTP_PORT').help, /587 uses STARTTLS/);
});

test('builds a commented Compose env file and appends custom key/value entries', () => {
  const source = '# First setting\nA=\n\n# Second setting\nB=default\n';
  const output = buildEnvFile(
    source,
    { A: 'secret $TOKEN "quoted" \\path', B: 'ready' },
    [{ id: 'custom-1', key: 'EXTRA', value: 'extra value' }],
  );

  assert.ok(output.includes(`A='secret $TOKEN "quoted" \\path'`));
  assert.ok(output.includes("B='ready'"));
  assert.ok(output.includes("EXTRA='extra value'"));
});

test('rejects duplicate names, invalid names, and multi-line values', () => {
  assert.throws(
    () => buildEnvFile('A=\n', { A: '' }, [{ id: 'custom-1', key: 'A', value: 'duplicate' }]),
    /duplicated/,
  );
  assert.throws(
    () => buildEnvFile('A=\n', { A: '' }, [{ id: 'custom-1', key: '2BAD', value: '' }]),
    /invalid/,
  );
  assert.throws(
    () => buildEnvFile('A=\n', { A: 'line 1\nline 2' }, []),
    /control characters/,
  );
});

test('parses alias metadata without displaying it as variable help', () => {
  const source = '# Alias: Test Alias\n# API endpoint used by this environment\nSERVICE_URL=https://example.test\n';
  const settings = parseTemplate(source);

  assert.equal(parseAlias(source), 'Test Alias');
  assert.equal(settings[0].help, 'API endpoint used by this environment');
  assert.equal(parseAlias('# Alias:   \nA=value\n'), null);
});

test('removes surrounding quotes from template default values', () => {
  const source = "A='x y'\nB=\"q\"\nC=plain\nD='it\\'s'\nE=''\n";
  const defaults = parseTemplate(source).map((setting) => setting.defaultValue);

  assert.deepEqual(defaults, ['x y', 'q', 'plain', "it's", '']);
  assert.equal(
    buildEnvFile(source, {}, []),
    "A='x y'\nB='q'\nC='plain'\nD='it\\'s'\nE=''\n",
  );
});
