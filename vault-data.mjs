// @ts-check

import { parseAlias, parseTemplate } from './env-data.mjs';

/**
 * @typedef {{ id: string, key: string, value: string }} CustomEntry
 * @typedef {{
 *   id: string,
 *   alias: string,
 *   sourceName: string,
 *   isDefault: boolean,
 *   template: string,
 *   settings: Record<string, string>,
 *   custom: CustomEntry[],
 * }} EnvVault
 * @typedef {{ schemaVersion: 2, vaults: EnvVault[], activeVaultId: string, counter?: number }} VaultData
 * @typedef {{ settings: Record<string, string>, custom: CustomEntry[], counter?: number }} LegacyVaultData
 * @typedef {VaultData | LegacyVaultData} StoredVaultData
 */

/**
 * @param {string} template
 * @returns {VaultData}
 */
export function createInitialVaultData(template) {
  const vault = createEnvVault(
    template,
    parseAlias(template) ?? 'Default',
    'env.example',
    true,
  );

  return {
    schemaVersion: 2,
    vaults: [vault],
    activeVaultId: vault.id,
  };
}

/**
 * @param {string} template
 * @param {string} alias
 * @param {string} sourceName
 * @param {boolean} [isDefault]
 * @returns {EnvVault}
 */
export function createEnvVault(template, alias, sourceName, isDefault = false) {
  const settings = Object.fromEntries(
    parseTemplate(template).map((setting) => [setting.key, setting.defaultValue]),
  );

  return {
    id: crypto.randomUUID(),
    alias,
    sourceName,
    isDefault,
    template,
    settings,
    custom: [],
  };
}

/**
 * @param {StoredVaultData} stored
 * @param {string} currentDefaultTemplate
 * @returns {VaultData}
 */
export function migrateVaultData(stored, currentDefaultTemplate) {
  if ('vaults' in stored) {
    const vaults = stored.vaults.map((vault) =>
      mergeVaultTemplate(vault, vault.isDefault ? currentDefaultTemplate : vault.template));
    const activeVaultId = vaults.some((vault) => vault.id === stored.activeVaultId)
      ? stored.activeVaultId
      : vaults[0].id;

    return withCounter({ schemaVersion: 2, vaults, activeVaultId }, stored.counter);
  }

  const data = createInitialVaultData(currentDefaultTemplate);
  const legacyVault = data.vaults[0];
  legacyVault.settings = { ...legacyVault.settings, ...stored.settings };
  legacyVault.custom = [...stored.custom];
  data.vaults[0] = mergeVaultTemplate(legacyVault, currentDefaultTemplate);

  return withCounter(data, stored.counter);
}

/**
 * Keeps the save counter (see vault.mjs) through a migration; vaults without one stay without one.
 * @param {VaultData} data
 * @param {number | undefined} counter
 * @returns {VaultData}
 */
function withCounter(data, counter) {
  if (counter !== undefined)
    data.counter = counter;

  return data;
}

/**
 * @param {string} alias
 * @param {EnvVault[]} existing
 * @returns {string}
 */
export function uniqueAlias(alias, existing) {
  const base = alias.trim() || 'New vault';
  const names = new Set(existing.map((vault) => vault.alias.trim().toLowerCase()));
  if (!names.has(base.toLowerCase()))
    return base;

  let suffix = 2;
  while (names.has(`${base} (${suffix})`.toLowerCase()))
    suffix += 1;

  return `${base} (${suffix})`;
}

/**
 * @param {EnvVault} vault
 * @param {string} template
 * @returns {EnvVault}
 */
export function mergeVaultTemplate(vault, template) {
  const settingsTemplate = parseTemplate(template);
  const currentKeys = new Set(settingsTemplate.map((setting) => setting.key));
  const custom = [...vault.custom];
  const oldSettings = { ...vault.settings };

  for (const [key, value] of Object.entries(oldSettings)) {
    if (!currentKeys.has(key) && !custom.some((entry) => entry.key === key))
      custom.push({ id: crypto.randomUUID(), key, value });
  }

  const settings = Object.fromEntries(settingsTemplate.map((setting) => {
    const oldCustom = custom.find((entry) => entry.key === setting.key);
    if (oldCustom)
      custom.splice(custom.indexOf(oldCustom), 1);

    return [
      setting.key,
      oldSettings[setting.key] ?? oldCustom?.value ?? setting.defaultValue,
    ];
  }));

  return {
    ...vault,
    alias: vault.alias.trim() || parseAlias(template) || vault.sourceName,
    template,
    settings,
    custom,
  };
}
