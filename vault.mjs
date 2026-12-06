// @ts-check

const STORAGE_KEY = 'env-manager-vault-v1';
const ITERATIONS = 600_000;
const AAD = new TextEncoder().encode('env-manager:v1');
const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

/**
 * @typedef {{ version: 1, iterations: number, salt: string, iv: string, ciphertext: string }} VaultEnvelope
 * @typedef {{ key: CryptoKey, envelope: VaultEnvelope }} CreatedVault
 * @typedef {{ key: CryptoKey, data: VaultData }} OpenVault
 * @typedef {{ id: string, key: string, value: string }} CustomEntry
 * @typedef {{ settings: Record<string, string>, custom: CustomEntry[] }} LegacyVaultData
 * @typedef {{
 *   id: string,
 *   alias: string,
 *   sourceName: string,
 *   isDefault: boolean,
 *   template: string,
 *   settings: Record<string, string>,
 *   custom: CustomEntry[],
 * }} EnvVault
 * @typedef {{ schemaVersion: 2, vaults: EnvVault[], activeVaultId: string }} VaultCollection
 * @typedef {LegacyVaultData | VaultCollection} VaultData
 */

/**
 * Creates a new encrypted vault and its in-memory encryption key.
 * @param {VaultData} data
 * @param {string} password
 * @returns {Promise<CreatedVault>}
 */
export async function createVault(data, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(password, salt);

  return {
    key,
    envelope: await sealVault(data, key, salt),
  };
}

/**
 * Encrypts updated vault data with an already-derived key and salt.
 * @param {VaultData} data
 * @param {CryptoKey} key
 * @param {Uint8Array | VaultEnvelope} saltOrEnvelope
 * @returns {Promise<VaultEnvelope>}
 */
export async function sealVault(data, key, saltOrEnvelope) {
  const salt = saltOrEnvelope instanceof Uint8Array
    ? saltOrEnvelope
    : fromBase64(saltOrEnvelope.salt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = ENCODER.encode(JSON.stringify(data));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: AAD },
    key,
    plaintext,
  );

  return {
    version: 1,
    iterations: ITERATIONS,
    salt: toBase64(salt),
    iv: toBase64(iv),
    ciphertext: toBase64(new Uint8Array(ciphertext)),
  };
}

/**
 * Opens and authenticates a saved vault using the supplied password.
 * @param {VaultEnvelope} envelope
 * @param {string} password
 * @returns {Promise<OpenVault>}
 */
export async function openVault(envelope, password) {
  if (!isVaultEnvelope(envelope))
    throw new Error('Invalid vault format.');
  if (envelope.version !== 1 || envelope.iterations !== ITERATIONS)
    throw new Error('Unsupported vault format.');

  const salt = fromBase64(envelope.salt);
  const iv = fromBase64(envelope.iv);
  if (salt.length !== 16 || iv.length !== 12)
    throw new Error('Invalid vault format.');

  const key = await deriveKey(password, salt);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: AAD },
    key,
    fromBase64(envelope.ciphertext),
  );
  const data = /** @type {VaultData} */ (JSON.parse(DECODER.decode(plaintext)));

  if (!isVaultData(data))
    throw new Error('Invalid vault data.');

  return { key, data };
}

/**
 * @returns {VaultEnvelope | null}
 */
export function readEnvelope() {
  const stored = localStorage.getItem(STORAGE_KEY);
  if (stored === null)
    return null;

  const envelope = /** @type {unknown} */ (JSON.parse(stored));
  if (!isEnvelope(envelope))
    throw new Error('Saved vault data is invalid.');

  return envelope;
}

/**
 * @param {VaultEnvelope} envelope
 */
export function writeEnvelope(envelope) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope));
}

/**
 * @param {unknown} value
 * @returns {value is VaultEnvelope}
 */
function isEnvelope(value) {
  if (typeof value !== 'object' || value === null)
    return false;

  const envelope = /** @type {Record<string, unknown>} */ (value);
  return envelope.version === 1
    && envelope.iterations === ITERATIONS
    && typeof envelope.salt === 'string'
    && typeof envelope.iv === 'string'
    && typeof envelope.ciphertext === 'string';
}

/**
 * @param {unknown} value
 * @returns {value is VaultEnvelope}
 */
export function isVaultEnvelope(value) {
  if (typeof value !== 'object' || value === null)
    return false;

  const envelope = /** @type {Record<string, unknown>} */ (value);
  return typeof envelope.version === 'number'
    && typeof envelope.iterations === 'number'
    && typeof envelope.salt === 'string'
    && typeof envelope.iv === 'string'
    && typeof envelope.ciphertext === 'string';
}

/**
 * @param {unknown} value
 * @returns {value is VaultData}
 */
function isVaultData(value) {
  if (typeof value !== 'object' || value === null)
    return false;

  const data = /** @type {Record<string, unknown>} */ (value);
  if (data.schemaVersion === 2) {
    if (!Array.isArray(data.vaults) || data.vaults.length === 0)
      return false;
    if (typeof data.activeVaultId !== 'string')
      return false;

    const vaults = /** @type {unknown[]} */ (data.vaults);
    const ids = new Set();
    for (const item of vaults) {
      if (typeof item !== 'object' || item === null)
        return false;

      const vault = /** @type {Record<string, unknown>} */ (item);
      if (typeof vault.id !== 'string' || ids.has(vault.id)
        || typeof vault.alias !== 'string'
        || typeof vault.sourceName !== 'string'
        || typeof vault.isDefault !== 'boolean'
        || typeof vault.template !== 'string'
        || !isStringRecord(vault.settings)
        || !isCustomEntries(vault.custom))
        return false;
      ids.add(vault.id);
    }

    return ids.has(data.activeVaultId);
  }

  if (typeof data.settings !== 'object' || data.settings === null || Array.isArray(data.settings))
    return false;
  if (!Array.isArray(data.custom))
    return false;

  return isStringRecord(data.settings) && isCustomEntries(data.custom);
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, string>}
 */
function isStringRecord(value) {
  return typeof value === 'object'
    && value !== null
    && !Array.isArray(value)
    && Object.values(value).every((item) => typeof item === 'string');
}

/**
 * @param {unknown} value
 * @returns {value is CustomEntry[]}
 */
function isCustomEntries(value) {
  return Array.isArray(value) && value.every((item) =>
    typeof item === 'object'
    && item !== null
    && typeof item.id === 'string'
    && typeof item.key === 'string'
    && typeof item.value === 'string');
}

/**
 * @param {string} password
 * @param {Uint8Array} salt
 * @returns {Promise<CryptoKey>}
 */
async function deriveKey(password, salt) {
  const material = await crypto.subtle.importKey(
    'raw',
    ENCODER.encode(password),
    'PBKDF2',
    false,
    ['deriveKey'],
  );

  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITERATIONS },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function toBase64(bytes) {
  let binary = '';
  for (const byte of bytes)
    binary += String.fromCharCode(byte);

  return btoa(binary);
}

/**
 * @param {string} value
 * @returns {Uint8Array}
 */
function fromBase64(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}
