// @ts-check

import { isVaultEnvelope } from './vault.mjs';

const STORAGE_KEY = 'env-manager-sync-v1';
const API_PATH = '/api/v1/vault';
const REQUEST_TIMEOUT_MS = 10_000;

/**
 * @typedef {{ version: 1, iterations: number, salt: string, iv: string, ciphertext: string }} VaultEnvelope
 * @typedef {{
 *   version: 1,
 *   endpoint: string,
 *   apiKey: string,
 *   revision: number | null,
 *   syncedEnvelopeHash: string | null,
 * }} SyncConfig
 * @typedef {{ revision: number, envelope: VaultEnvelope }} RemoteVault
 */

/**
 * @param {string} endpoint
 * @param {string} apiKey
 * @returns {{ endpoint: string, apiKey: string }}
 */
export function validateSyncSettings(endpoint, apiKey) {
  const parsed = new URL(endpoint.trim());
  const isLoopback = parsed.hostname === 'localhost'
    || parsed.hostname === '127.0.0.1'
    || parsed.hostname === '[::1]';
  if ((parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback))
    || parsed.username
    || parsed.password
    || !/^(\/|(\/[A-Za-z0-9._~-]+)+\/?)$/.test(parsed.pathname)
    || parsed.search
    || parsed.hash)
    throw new Error('Enter an HTTPS Worker address without a query or credentials.');

  const normalizedKey = apiKey.trim();
  if (normalizedKey.length < 32 || !/^[\x21-\x7e]+$/.test(normalizedKey))
    throw new Error('The sync API key must be at least 32 characters.');

  return {
    endpoint: parsed.origin + parsed.pathname.replace(/\/+$/, ''),
    apiKey: normalizedKey,
  };
}

/**
 * @returns {SyncConfig | null}
 */
export function readSyncConfig() {
  const stored = localStorage.getItem(STORAGE_KEY);
  if (stored === null)
    return null;

  const value = /** @type {unknown} */ (JSON.parse(stored));
  if (typeof value !== 'object' || value === null)
    throw new Error('Saved sync settings are invalid.');

  const config = /** @type {Record<string, unknown>} */ (value);
  if (config.version !== 1
    || typeof config.endpoint !== 'string'
    || typeof config.apiKey !== 'string'
    || !(config.revision === null
      || (Number.isSafeInteger(config.revision) && config.revision >= 1))
    || !(config.syncedEnvelopeHash === null
      || (typeof config.syncedEnvelopeHash === 'string'
        && /^[\da-f]{64}$/.test(config.syncedEnvelopeHash))))
    throw new Error('Saved sync settings are invalid.');

  const settings = validateSyncSettings(config.endpoint, config.apiKey);
  if (settings.endpoint !== config.endpoint || settings.apiKey !== config.apiKey)
    throw new Error('Saved sync settings are invalid.');

  return /** @type {SyncConfig} */ (config);
}

/**
 * @param {string} endpoint
 * @param {string} apiKey
 * @returns {SyncConfig}
 */
export function saveSyncConfig(endpoint, apiKey) {
  const settings = validateSyncSettings(endpoint, apiKey);
  /** @type {SyncConfig | null} */
  let previous = null;
  try {
    previous = readSyncConfig();
  } catch {
    previous = null;
  }
  const config = {
    version: 1,
    ...settings,
    revision: previous?.endpoint === settings.endpoint ? previous.revision : null,
    syncedEnvelopeHash: previous?.endpoint === settings.endpoint
      ? previous.syncedEnvelopeHash
      : null,
  };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(config));
  return config;
}

/**
 * @param {SyncConfig} config
 * @param {string | null} localHash
 * @param {number | null} remoteRevision
 * @param {string | null} remoteHash
 * @returns {'push' | 'pull' | 'synced' | 'conflict' | 'empty'}
 */
export function decideSyncAction(config, localHash, remoteRevision, remoteHash) {
  if (remoteRevision === null) {
    if (config.revision !== null)
      return 'conflict';
    return localHash ? 'push' : 'empty';
  }

  if (remoteRevision === config.revision
    && config.syncedEnvelopeHash
    && remoteHash !== config.syncedEnvelopeHash)
    return 'conflict';

  if (localHash && localHash === remoteHash)
    return 'synced';

  if (config.revision === null) {
    if (!localHash)
      return 'pull';
    return 'conflict';
  }

  if (remoteRevision < config.revision)
    return 'conflict';
  if (remoteRevision > config.revision) {
    if (!localHash || localHash === config.syncedEnvelopeHash)
      return 'pull';
    return 'conflict';
  }

  if (!localHash)
    return 'pull';
  if (localHash === remoteHash)
    return 'synced';
  if (config.syncedEnvelopeHash && localHash === config.syncedEnvelopeHash)
    return 'conflict';
  return config.syncedEnvelopeHash ? 'push' : 'conflict';
}

export function disableSync() {
  localStorage.removeItem(STORAGE_KEY);
}

/**
 * @param {SyncConfig} config
 * @param {number | null} revision
 * @param {string | null} syncedEnvelopeHash
 * @returns {boolean}
 */
export function saveSyncState(config, revision, syncedEnvelopeHash) {
  const current = readSyncConfig();
  if (!current || current.endpoint !== config.endpoint || current.apiKey !== config.apiKey)
    return false;

  localStorage.setItem(STORAGE_KEY, JSON.stringify({
    ...current,
    revision,
    syncedEnvelopeHash,
  }));
  return true;
}

/**
 * @param {SyncConfig} config
 * @param {(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>} [fetchImpl]
 * @returns {Promise<RemoteVault | null>}
 */
export async function fetchRemoteVault(config, fetchImpl = fetch) {
  const response = await request(config, fetchImpl, API_PATH, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${config.apiKey}`,
    },
  });

  if (response.status === 404) {
    let value;
    try {
      value = await response.json();
    } catch {
      throw new SyncRequestError(404);
    }
    if (typeof value === 'object' && value !== null && value.error === 'not_found')
      return null;
    throw new SyncRequestError(404);
  }
  if (!response.ok)
    throw new SyncRequestError(response.status);

  const value = /** @type {unknown} */ (await response.json());
  if (typeof value !== 'object' || value === null)
    throw new Error('The sync service returned an invalid response.');

  const remote = /** @type {Record<string, unknown>} */ (value);
  if (typeof remote.revision !== 'number'
    || !Number.isSafeInteger(remote.revision)
    || remote.revision < 1
    || !isVaultEnvelope(remote.envelope))
    throw new Error('The sync service returned an invalid vault.');

  return /** @type {RemoteVault} */ (remote);
}

/**
 * @param {SyncConfig} config
 * @param {VaultEnvelope} envelope
 * @param {number | null} expectedRevision
 * @param {(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>} [fetchImpl]
 * @returns {Promise<number>}
 */
export async function putRemoteVault(
  config,
  envelope,
  expectedRevision,
  fetchImpl = fetch,
) {
  const headers = new Headers({
    Authorization: `Bearer ${config.apiKey}`,
    'Content-Type': 'application/json',
  });
  if (expectedRevision === null)
    headers.set('If-None-Match', '*');
  else
    headers.set('If-Match', `"${expectedRevision}"`);

  const response = await request(config, fetchImpl, API_PATH, {
    method: 'PUT',
    headers,
    body: JSON.stringify(envelope),
  });
  if (response.status === 409)
    throw new SyncConflictError();
  if (!response.ok)
    throw new SyncRequestError(response.status);

  const value = /** @type {unknown} */ (await response.json());
  if (typeof value !== 'object' || value === null
    || typeof value.revision !== 'number'
    || !Number.isSafeInteger(value.revision)
    || value.revision < 1)
    throw new Error('The sync service returned an invalid save response.');

  return /** @type {{ revision: number }} */ (value).revision;
}

/**
 * @param {VaultEnvelope} envelope
 * @returns {Promise<string>}
 */
export async function hashVaultEnvelope(envelope) {
  const bytes = new TextEncoder().encode(JSON.stringify(envelope));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export class SyncRequestError extends Error {
  /**
   * @param {number} status
   */
  constructor(status) {
    super(`The sync service returned HTTP ${status}.`);
    this.name = 'SyncRequestError';
    this.status = status;
  }
}

export class SyncConflictError extends Error {
  constructor() {
    super('The remote vault changed since this device last synced.');
    this.name = 'SyncConflictError';
  }
}

/**
 * @param {SyncConfig} config
 * @param {(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>} fetchImpl
 * @param {string} path
 * @param {RequestInit} init
 * @returns {Promise<Response>}
 */
async function request(config, fetchImpl, path, init) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await fetchImpl(new URL(`${config.endpoint}${path}`), {
      ...init,
      credentials: 'omit',
      signal: controller.signal,
      cache: 'no-store',
    });
  } finally {
    clearTimeout(timeout);
  }
}
