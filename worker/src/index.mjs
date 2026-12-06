// @ts-check

const API_PATH = '/api/v1/vault';
const MAX_BODY_BYTES = 7 * 1024 * 1024;
const ENVELOPE_ITERATIONS = 600_000;

/**
 * @typedef {{ version: 1, iterations: number, salt: string, iv: string, ciphertext: string }} VaultEnvelope
 * @typedef {{ revision: number, envelope: VaultEnvelope }} StoredVault
 * @typedef {{
 *   get: (key: string) => Promise<unknown>,
 *   put: (key: string, value: StoredVault) => Promise<void>,
 * }} VaultTransaction
 * @typedef {{
 *   get: (key: string) => Promise<unknown>,
 *   transaction: <T>(callback: (transaction: VaultTransaction) => Promise<T>) => Promise<T>,
 * }} VaultStorage
 * @typedef {{ storage: VaultStorage }} VaultState
 * @typedef {{
 *   idFromName: (name: string) => unknown,
 *   get: (id: unknown) => { fetch: (request: Request) => Promise<Response> },
 * }} VaultNamespace
 */

export default {
  /**
   * @param {Request} request
   * @param {{ SYNC_API_KEY?: string, ALLOWED_ORIGINS?: string, BASE_PATH?: string, VAULT_STORE: VaultNamespace }} env
   */
  async fetch(request, env) {
    const origin = request.headers.get('Origin');
    const allowedOrigins = (env.ALLOWED_ORIGINS ?? '')
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);

    if (origin && !allowedOrigins.includes(origin))
      return json({ error: 'origin_not_allowed' }, 403);

    const corsHeaders = origin
      ? {
          'Access-Control-Allow-Origin': origin,
          'Access-Control-Allow-Methods': 'GET, PUT, OPTIONS',
          'Access-Control-Allow-Headers': 'Authorization, Content-Type, If-Match, If-None-Match',
          'Access-Control-Max-Age': '600',
          'Vary': 'Origin',
        }
      : {};

    if (request.method === 'OPTIONS')
      return new Response(null, { status: 204, headers: corsHeaders });

    const url = new URL(request.url);
    const basePath = (env.BASE_PATH ?? '').replace(/\/+$/, '');
    if (url.pathname !== basePath + API_PATH)
      return withCors(json({ error: 'route_not_found' }, 404), corsHeaders);
    if (request.method !== 'GET' && request.method !== 'PUT')
      return withCors(json({ error: 'method_not_allowed' }, 405), corsHeaders);

    const expectedKey = env.SYNC_API_KEY;
    if (!expectedKey || expectedKey.length < 32)
      return withCors(json({ error: 'sync_not_configured' }, 503), corsHeaders);

    const authorization = request.headers.get('Authorization') ?? '';
    const providedKey = authorization.startsWith('Bearer ')
      ? authorization.slice('Bearer '.length)
      : '';
    if (!constantTimeEqual(providedKey, expectedKey))
      return withCors(json({ error: 'unauthorized' }, 401), corsHeaders);

    const id = env.VAULT_STORE.idFromName('single-vault');
    const stub = env.VAULT_STORE.get(id);
    return withCors(await stub.fetch(request), corsHeaders);
  },
};

export class VaultStore {
  /**
   * @param {VaultState} state
   */
  constructor(state) {
    this.state = state;
  }

  /**
   * @param {Request} request
   */
  async fetch(request) {
    if (request.method === 'GET') {
      const current = await this.state.storage.get('vault');
      if (current === undefined)
        return json({ error: 'not_found' }, 404);
      if (!isStoredVault(current))
        return json({ error: 'storage_invalid' }, 500);

      return json(current, 200, { ETag: `"${current.revision}"` });
    }

    const body = await readRequestBody(request);
    if (!body)
      return json({ error: 'invalid_vault' }, 400);

    const condition = parseWriteCondition(request.headers);
    if (!condition)
      return json({ error: 'precondition_required' }, 428);

    try {
      const result = await this.state.storage.transaction(async (transaction) => {
        const current = await transaction.get('vault');
        if (current !== undefined && !isStoredVault(current))
          return { status: 500, body: { error: 'storage_invalid' } };

        if ((current === undefined && condition.type !== 'create')
          || (current !== undefined
            && (condition.type !== 'revision' || condition.revision !== current.revision))) {
          return {
            status: 409,
            body: { error: 'conflict', revision: current?.revision ?? null },
          };
        }

        const record = {
          revision: (current?.revision ?? 0) + 1,
          envelope: body,
        };
        await transaction.put('vault', record);
        return { status: 200, body: { revision: record.revision } };
      });

      const headers = result.status === 200
        ? { ETag: `"${result.body.revision}"` }
        : {};
      return json(result.body, result.status, headers);
    } catch {
      return json({ error: 'storage_unavailable' }, 503);
    }
  }
}

/**
 * @param {Request} request
 * @returns {Promise<VaultEnvelope | null>}
 */
async function readRequestBody(request) {
  const contentLength = request.headers.get('Content-Length');
  if (contentLength !== null
    && (!/^\d+$/.test(contentLength) || Number(contentLength) > MAX_BODY_BYTES))
    return null;

  const reader = request.body?.getReader();
  if (!reader)
    return null;

  /** @type {Uint8Array[]} */
  const chunks = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done)
        break;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_BODY_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }

  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  let value;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  return isVaultEnvelope(value) ? value : null;
}

/**
 * @param {Headers} headers
 * @returns {{ type: 'create' } | { type: 'revision', revision: number } | null}
 */
function parseWriteCondition(headers) {
  if (headers.has('If-None-Match') && headers.has('If-Match'))
    return null;

  if (headers.get('If-None-Match') === '*')
    return { type: 'create' };

  const match = /^"([1-9]\d*)"$/.exec(headers.get('If-Match') ?? '');
  if (!match)
    return null;

  const revision = Number(match[1]);
  return Number.isSafeInteger(revision)
    ? { type: 'revision', revision }
    : null;
}

/**
 * @param {unknown} value
 * @returns {value is StoredVault}
 */
function isStoredVault(value) {
  if (typeof value !== 'object' || value === null)
    return false;

  const stored = /** @type {Record<string, unknown>} */ (value);
  return typeof stored.revision === 'number'
    && Number.isSafeInteger(stored.revision)
    && stored.revision >= 1
    && isVaultEnvelope(stored.envelope);
}

/**
 * @param {unknown} value
 * @returns {value is VaultEnvelope}
 */
function isVaultEnvelope(value) {
  if (typeof value !== 'object' || value === null)
    return false;

  const envelope = /** @type {Record<string, unknown>} */ (value);
  return envelope.version === 1
    && envelope.iterations === ENVELOPE_ITERATIONS
    && typeof envelope.salt === 'string'
    && typeof envelope.iv === 'string'
    && typeof envelope.ciphertext === 'string'
    && envelope.salt.length <= 128
    && envelope.iv.length <= 128
    && envelope.ciphertext.length <= MAX_BODY_BYTES;
}

/**
 * @param {string} actual
 * @param {string} expected
 * @returns {boolean}
 */
function constantTimeEqual(actual, expected) {
  if (actual.length !== expected.length)
    return false;

  let difference = 0;
  for (let index = 0; index < actual.length; index++)
    difference |= actual.charCodeAt(index) ^ expected.charCodeAt(index);
  return difference === 0;
}

/**
 * @param {unknown} body
 * @param {number} [status]
 * @param {Record<string, string>} [headers]
 */
function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Cache-Control': 'no-store',
      'Content-Type': 'application/json; charset=utf-8',
      ...headers,
    },
  });
}

/**
 * @param {Response} response
 * @param {Record<string, string>} headers
 */
function withCors(response, headers) {
  const mergedHeaders = new Headers(response.headers);
  for (const [name, value] of Object.entries(headers))
    mergedHeaders.set(name, value);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: mergedHeaders,
  });
}
