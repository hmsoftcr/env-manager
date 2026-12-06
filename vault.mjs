// @ts-check

const STORAGE_KEY = 'env-manager-vault-v1';
const PREVIOUS_KEY = 'env-manager-vault-previous-v1';
const COUNTER_FLOOR_KEY = 'env-manager-counter-floor-v1';
export const MIN_PASSWORD_LENGTH = 12;
const ITERATIONS = 600_000;
const AAD = new TextEncoder().encode('env-manager:v1');
const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

/**
 * @typedef {{ version: 1, iterations: number, salt: string, iv: string, ciphertext: string }} VaultEnvelope
 * @typedef {{ key: CryptoKey, envelope: VaultEnvelope }} CreatedVault
 * @typedef {{ key: CryptoKey, data: VaultData }} OpenVault
 * @typedef {{ id: string, key: string, value: string }} CustomEntry
 * @typedef {{ settings: Record<string, string>, custom: CustomEntry[], counter?: number }} LegacyVaultData
 * @typedef {{
 *   id: string,
 *   alias: string,
 *   sourceName: string,
 *   isDefault: boolean,
 *   template: string,
 *   settings: Record<string, string>,
 *   custom: CustomEntry[],
 * }} EnvVault
 * @typedef {{ schemaVersion: 2, vaults: EnvVault[], activeVaultId: string, counter?: number }} VaultCollection
 * @typedef {LegacyVaultData | VaultCollection} VaultData
 */

/**
 * Thrown when a vault opens but carries an older save counter than this device has already seen,
 * which means an old copy was served in place of the latest one.
 */
export class RollbackError extends Error {
  constructor() {
    super('The vault is older than a version this device has already seen.');
    this.name = 'RollbackError';
  }
}

/**
 * Passwords are compared as NFKC-normalized text so the same visible password gives the same key on
 * every keyboard and operating system.
 * @param {string} password
 * @returns {string}
 */
function normalizePassword(password) {
  return password.normalize('NFKC');
}

/**
 * @param {string} password
 * @returns {boolean}
 */
export function isAcceptablePassword(password) {
  return [...normalizePassword(password)].length >= MIN_PASSWORD_LENGTH;
}

/**
 * The save counter stored inside the encrypted data; vaults saved before it existed count as 0.
 * @param {VaultData} data
 * @returns {number}
 */
export function dataCounter(data) {
  const counter = /** @type {{ counter?: unknown }} */ (data).counter;
  return typeof counter === 'number' && Number.isSafeInteger(counter) && counter >= 0 ? counter : 0;
}

/**
 * The highest save counter this device has written or opened.
 * @returns {number}
 */
export function readCounterFloor() {
  const value = Number(localStorage.getItem(COUNTER_FLOOR_KEY));
  return Number.isSafeInteger(value) && value > 0 ? value : 0;
}

/**
 * @param {number} counter
 */
export function raiseCounterFloor(counter) {
  if (counter > readCounterFloor())
    localStorage.setItem(COUNTER_FLOOR_KEY, String(counter));
}

/**
 * Keeps the copy that a remote vault is about to replace, so a rolled-back remote can be undone.
 * @param {VaultEnvelope | null} envelope
 */
export function stashPreviousEnvelope(envelope) {
  if (envelope)
    localStorage.setItem(PREVIOUS_KEY, JSON.stringify(envelope));
}

/**
 * @returns {VaultEnvelope | null}
 */
export function readPreviousEnvelope() {
  const stored = localStorage.getItem(PREVIOUS_KEY);
  if (stored === null)
    return null;

  try {
    const envelope = /** @type {unknown} */ (JSON.parse(stored));
    return isVaultEnvelope(envelope) ? envelope : null;
  } catch {
    return null;
  }
}

/**
 * Creates a new encrypted vault and its in-memory encryption key.
 * @param {VaultData} data
 * @param {string} password
 * @returns {Promise<CreatedVault>}
 */
export async function createVault(data, password) {
  if (!isAcceptablePassword(password))
    throw new Error(`The password must have at least ${MIN_PASSWORD_LENGTH} characters.`);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(normalizePassword(password), salt);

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
 * Opens and authenticates a saved vault using the supplied password. Vaults created before passwords were
 * normalized are opened with the raw password as a fallback. A vault whose save counter is below
 * `minimumCounter` is refused with a RollbackError.
 * @param {VaultEnvelope} envelope
 * @param {string} password
 * @param {number} [minimumCounter]
 * @returns {Promise<OpenVault>}
 */
export async function openVault(envelope, password, minimumCounter = 0) {
  if (!isVaultEnvelope(envelope))
    throw new Error('Invalid vault format.');
  if (envelope.version !== 1 || envelope.iterations !== ITERATIONS)
    throw new Error('Unsupported vault format.');

  const salt = fromBase64(envelope.salt);
  const iv = fromBase64(envelope.iv);
  if (salt.length !== 16 || iv.length !== 12)
    throw new Error('Invalid vault format.');

  const ciphertext = fromBase64(envelope.ciphertext);
  const normalized = normalizePassword(password);
  const candidates = normalized === password ? [password] : [normalized, password];

  /** @type {unknown} */
  let failure = new Error('The vault could not be decrypted.');
  for (const candidate of candidates) {
    const key = await deriveKey(candidate, salt);
    /** @type {ArrayBuffer} */
    let plaintext;
    try {
      plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: AAD },
        key,
        ciphertext,
      );
    } catch (error) {
      failure = error;
      continue;
    }

    const data = /** @type {VaultData} */ (JSON.parse(DECODER.decode(plaintext)));
    if (!isVaultData(data))
      throw new Error('Invalid vault data.');
    if (dataCounter(data) < minimumCounter)
      throw new RollbackError();

    return { key, data };
  }

  throw failure;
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
  if (data.counter !== undefined
    && !(typeof data.counter === 'number' && Number.isSafeInteger(data.counter) && data.counter >= 0))
    return false;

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
