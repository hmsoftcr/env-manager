// @ts-check

const KEY_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;

/**
 * @typedef {{ key: string, defaultValue: string, help: string }} TemplateSetting
 */

/**
 * Reads variable names, defaults, and their comments from the safe template.
 * @param {string} text
 * @returns {TemplateSetting[]}
 */
export function parseTemplate(text) {
  /** @type {TemplateSetting[]} */
  const settings = [];

  /** @type {string[]} */
  let comments = [];
  let groupHelp = '';

  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === '') {
      comments = [];
      groupHelp = '';
      continue;
    }

    if (line.startsWith('#')) {
      const comment = line.slice(1).replace(/^ /, '');
      if (!/^Alias:\s*/i.test(comment))
        comments.push(comment);
      continue;
    }

    const match = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (!match)
      continue;

    const [key, defaultValue] = [match[1], unquoteValue(match[2])];
    const directHelp = comments.join('\n').trim();
    if (directHelp)
      groupHelp = directHelp;

    settings.push({
      key,
      defaultValue,
      help: directHelp || groupHelp,
    });
    comments = [];
  }

  return settings;
}

/**
 * Reads an optional `# Alias: ...` metadata comment from a template.
 * @param {string} text
 * @returns {string | null}
 */
export function parseAlias(text) {
  const match = /^[ \t]*#[ \t]*Alias:[ \t]*(.+?)[ \t]*$/im.exec(text);
  return match?.[1]?.trim() || null;
}

/**
 * Builds a Compose-compatible .env file while retaining template comments and order.
 * @param {string} template
 * @param {Record<string, string>} values
 * @param {{ id: string, key: string, value: string }[]} customEntries
 * @returns {string}
 */
export function buildEnvFile(template, values, customEntries) {
  const templateKeys = new Set();
  const lines = template.split(/\r?\n/).map((line) => {
    const match = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (!match)
      return line;

    const [, key, rawDefault] = match;
    const defaultValue = unquoteValue(rawDefault);
    templateKeys.add(key);
    return `${key}=${formatComposeValue(values[key] ?? defaultValue)}`;
  });

  const customKeys = new Set();
  for (const entry of customEntries) {
    if (!KEY_PATTERN.test(entry.key))
      throw new Error('A custom variable name is invalid.');
    if (templateKeys.has(entry.key) || customKeys.has(entry.key))
      throw new Error(`The variable "${entry.key}" is duplicated.`);

    customKeys.add(entry.key);
    assertSingleLine(entry.value);
  }

  const output = lines.join('\n').replace(/\n*$/, '');
  if (customEntries.length === 0)
    return `${output}\n`;

  const customLines = customEntries.map((entry) => `${entry.key}=${formatComposeValue(entry.value)}`);
  return `${output}\n\n# Additional variables added locally\n${customLines.join('\n')}\n`;
}

/**
 * Removes one pair of matching surrounding quotes from a template value.
 * @param {string} raw
 * @returns {string}
 */
export function unquoteValue(raw) {
  const value = raw.trim();
  if (value.length >= 2) {
    if (value.startsWith("'") && value.endsWith("'"))
      return value.slice(1, -1).replaceAll("\\'", "'");
    if (value.startsWith('"') && value.endsWith('"'))
      return value.slice(1, -1).replace(/\\(["\\$])/g, '$1');
  }
  return raw;
}

/**
 * @param {string} value
 * @returns {string}
 */
function formatComposeValue(value) {
  assertSingleLine(value);

  const escaped = value.replaceAll("'", "\\'");

  return `'${escaped}'`;
}

/**
 * @param {string} value
 */
function assertSingleLine(value) {
  if (CONTROL_CHARACTERS.test(value))
    throw new Error('Values must not contain line breaks or control characters.');
}
