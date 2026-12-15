import QRCode from 'qrcode';

type JsonObject = Record<string, unknown>;

export interface Field {
  label: string;
  value: string;
}

export interface Otp {
  label: string;
  uri: string;
  secret: string;
  settings: string;
  image: string;
  sizeMm: number;
}

export interface Entry {
  name: string;
  type: string;
  folder: string;
  fields: Field[];
  otps: Otp[];
  /** OTP values for which no QR code could be generated. */
  failedOtps: number;
  warnings: string[];
}

export interface Vault {
  name: string;
  entries: Entry[];
}

export interface Backup {
  version: string;
  vaults: Vault[];
  itemCount: number;
  otpCount: number;
  failedOtpCount: number;
  warningCount: number;
}

function invalid(path: string, reason: string): never {
  throw new Error(`${path}: ${reason}. No output was generated.`);
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function object(value: unknown, path: string): JsonObject {
  if (!isObject(value)) invalid(path, 'expected an object');
  return value;
}

function text(value: unknown, path: string): string {
  if (typeof value !== 'string') invalid(path, 'expected a string');
  return value;
}

function optionalText(value: unknown, path: string): string {
  return value === undefined || value === null ? '' : text(value, path);
}

function array(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) invalid(path, 'expected an array');
  return value;
}

function base32(value: string, path: string): string {
  const unpadded = value.replace(/=+$/, '');
  if (!/^[A-Z2-7]+={0,6}$/i.test(value) || ![0, 2, 4, 5, 7].includes(unpadded.length % 8)) {
    invalid(path, 'invalid Base32 OTP secret');
  }
  return unpadded.toUpperCase();
}

// Repairs harmless formatting differences; a strictly valid value is returned unchanged.
function normalizeOtp(value: string): string {
  const trimmed = value.trim();
  if (!/^otpauth:\/\//i.test(trimmed)) return trimmed.replace(/\s+/g, '');
  return trimmed
    .replace(/^otpauth:\/\/[^/?#]*/i, (prefix) => prefix.toLowerCase())
    .replace(/([?&]secret=)([^&#]*)/g, (_, key: string, secret: string) => key + secret.replace(/\s|%20|\+/g, ''))
    .replace(/([?&]algorithm=)([^&#]*)/g, (_, key: string, algorithm: string) => key + algorithm.toUpperCase())
    .replaceAll(' ', '%20');
}

async function otp(value: string, label: string, name: string, path: string): Promise<Otp> {
  let uri = value;
  if (!value.startsWith('otpauth://')) {
    const secret = base32(value, path);
    uri = `otpauth://totp/${encodeURIComponent(name || 'Account')}?secret=${secret}`;
  }
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    invalid(path, 'invalid OTP URI');
  }
  if (
    /\s/.test(uri) || parsed.protocol !== 'otpauth:' ||
    !['totp', 'hotp'].includes(parsed.hostname) ||
    parsed.username || parsed.password || parsed.port || parsed.hash ||
    parsed.pathname.length < 2
  ) {
    invalid(path, 'unsupported OTP URI (expected otpauth://totp/ or otpauth://hotp/)');
  }
  for (const key of parsed.searchParams.keys()) {
    if (parsed.searchParams.getAll(key).length !== 1) invalid(path, 'duplicate OTP parameters');
  }
  const secret = base32(parsed.searchParams.get('secret') ?? '', path);
  const algorithm = parsed.searchParams.get('algorithm') ?? 'SHA1';
  const digits = parsed.searchParams.get('digits') ?? '6';
  if (!['SHA1', 'SHA256', 'SHA512'].includes(algorithm) || !['6', '8'].includes(digits)) {
    invalid(path, 'unsupported OTP algorithm or digit count');
  }
  const kind = parsed.hostname.toUpperCase();
  const parameter = kind === 'TOTP' ? 'period' : 'counter';
  const interval = parsed.searchParams.get(parameter) ?? (kind === 'TOTP' ? '30' : '');
  if (!/^\d+$/.test(interval) || !Number.isSafeInteger(Number(interval)) ||
      Number(interval) < (kind === 'TOTP' ? 1 : 0)) {
    invalid(path, 'invalid or missing OTP period/counter');
  }
  const settings = `${kind}, ${algorithm}, ${digits} digits, ${
    kind === 'TOTP' ? `every ${interval} seconds` : `counter ${interval}`
  }`;
  let image: string;
  let sizeMm: number;
  try {
    const modules = QRCode.create(uri, { errorCorrectionLevel: 'M' }).modules.size;
    sizeMm = Math.max(38, (modules + 8) * 0.5);
    image = await QRCode.toDataURL(uri, {
      errorCorrectionLevel: 'M', margin: 4, scale: 8,
      color: { dark: '#000000', light: '#ffffff' },
    });
  } catch {
    invalid(path, 'OTP URI could not be encoded as a QR code (it may be too long)');
  }
  return { label, uri, secret, settings, image, sizeMm };
}

function memberLabel(label: string, key: string | number, child: unknown): string {
  let part: string;
  if (typeof key === 'number') {
    const name = isObject(child) ? child.fieldName || child.sectionName : undefined;
    part = typeof name === 'string' ? name : String(key + 1);
  } else if (['data', 'sections', 'sectionFields', 'extraFields'].includes(key) && typeof child === 'object') {
    part = '';
  } else {
    const words = key.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
    part = words.charAt(0).toUpperCase() + words.slice(1);
  }
  return [label, part].filter(Boolean).join(' / ');
}

// Lists every value as literal text, so nothing has to be unescaped by hand.
// OTP values are skipped here because collectOtps handles them.
function flatten(value: unknown, label: string): Field[] {
  if (value === null || value === undefined || value === '') return [];
  if (typeof value !== 'object') return [{ label, value: String(value) }];
  if (Array.isArray(value)) {
    return value.flatMap((child, index) => flatten(child, memberLabel(label, index, child)));
  }
  const members = value as JsonObject;
  const isCustomField = typeof members.fieldName === 'string' && isObject(members.data);
  if (isCustomField && (members.data as JsonObject).content === '' && Object.keys(members.data as JsonObject).length === 1) {
    return [{ label: `${label} (empty)`, value: '' }];
  }
  return Object.entries(members).flatMap(([key, child]) => {
    if (key === 'totpUri') return [];
    if (isCustomField && ['fieldName', 'type'].includes(key)) return [];
    if (key === 'sectionName' && Array.isArray(members.sectionFields)) return [];
    // The value of a custom field is labelled with the field name alone.
    if (key === 'content' && typeof child === 'string' && Object.keys(members).length === 1 && label) {
      return flatten(child, label);
    }
    return flatten(child, memberLabel(label, key, child));
  });
}

function jsonString(value: string): string {
  return JSON.stringify(value).replace(/[^\x20-\x7e]/gu, (character) =>
    character.split('').map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''));
}

// Ordinary spaces and line breaks are expected in general text, unlike in passwords.
function hasHiddenCharacters(value: string): boolean {
  const lines = value.replaceAll('\r\n', '\n');
  return /[^\S \n]|(?!\n)\p{C}/u.test(lines) || (!lines.includes('\n') && /^ | $| {2}/.test(lines));
}

interface OtpCollection {
  otps: Otp[];
  retained: Field[];
  failed: number;
  warnings: string[];
}

async function collectOtps(value: unknown, path: string, name: string, label: string): Promise<OtpCollection> {
  if (value === null || typeof value !== 'object') return { otps: [], retained: [], failed: 0, warnings: [] };
  const results: OtpCollection = { otps: [], retained: [], failed: 0, warnings: [] };
  const members = Array.isArray(value) ? value.entries() : Object.entries(value);
  for (const [key, child] of members) {
    const childPath = `${path}.${key}`;
    if (key === 'passkeys') continue;
    if (key === 'totpUri') {
      const uri = optionalText(child, childPath);
      if (uri !== '') {
        try {
          const normalized = normalizeOtp(uri);
          results.otps.push(await otp(normalized, label, name, childPath));
          if (normalized !== uri) {
            results.retained.push({ label: `${label} original value (QR uses a normalized copy)`, value: uri });
          }
        } catch {
          results.failed += 1;
          results.retained.push({ label: `${label} setup value (no QR generated)`, value: uri });
          results.warnings.push(
            'OTP value is unsupported or malformed: retained exactly as written, but no QR code was generated. Configure it manually and compare the first code with Proton Pass.',
          );
        }
      }
    } else {
      const nested = await collectOtps(child, childPath, name, memberLabel(label, key, child));
      results.otps.push(...nested.otps);
      results.retained.push(...nested.retained);
      results.failed += nested.failed;
      results.warnings.push(...nested.warnings);
    }
  }
  return results;
}

function folderName(vault: JsonObject, folderId: unknown, path: string, warnings: string[]): string {
  if (folderId === undefined || folderId === null || folderId === '') return '';
  const id = text(folderId, `${path}.folderId`);
  const folders = array(vault.folders ?? [], `${path}.vault.folders`);
  const byId = new Map<string, { name: string; parent: string }>();
  folders.forEach((value, index) => {
    const p = `${path}.vault.folders[${index}]`;
    const folder = object(value, p);
    const key = text(folder.folderId, `${p}.folderId`);
    if (byId.has(key)) invalid(p, 'duplicate folder ID');
    byId.set(key, {
      name: text(folder.name, `${p}.name`),
      parent: folder.parentFolderId === null ? '' : optionalText(folder.parentFolderId, `${p}.parentFolderId`),
    });
  });
  const names: string[] = [];
  const seen = new Set<string>();
  let current = id;
  while (current) {
    if (seen.has(current)) invalid(path, 'folder hierarchy contains a cycle');
    seen.add(current);
    const folder = byId.get(current);
    if (!folder) {
      warnings.push('Folder information is incomplete in the export. Check the location of this entry manually.');
      break;
    }
    names.unshift(folder.name);
    current = folder.parent;
  }
  return names.join(' / ');
}

async function entry(value: unknown, vault: JsonObject, path: string): Promise<Entry> {
  const item = object(value, path);
  const data = object(item.data, `${path}.data`);
  const metadata = object(data.metadata, `${path}.data.metadata`);
  const content = object(data.content, `${path}.data.content`);
  const name = text(metadata.name, `${path}.data.metadata.name`);
  const type = text(data.type, `${path}.data.type`);
  const warnings: string[] = [];
  const knownType = ['login', 'note', 'alias', 'creditCard', 'identity', 'sshKey', 'wifi', 'custom'].includes(type);
  if (!knownType) {
    warnings.push('Unrecognized item type: content retained as JSON. Check this entry manually.');
  }
  if (item.state !== undefined && item.state !== 1 && item.state !== 2) {
    warnings.push('Unrecognized item state: entry included. Check whether it is active or trashed.');
  }
  const fields: Field[] = [];
  const add = (label: string, value: string) => {
    if (value !== '') fields.push({ label, value });
  };
  const addAll = (additions: Field[]) => {
    for (const field of additions) {
      fields.push(field);
      if (hasHiddenCharacters(field.value)) {
        add(`${field.label} (JSON string; includes surrounding quotes)`, jsonString(field.value));
        warnings.push(`"${field.label}" contains unusual whitespace or invisible characters. Use its JSON string to disambiguate exact characters.`);
      }
    }
  };
  const remaining = { ...content };
  if (type === 'login') {
    for (const [key, label] of [
      ['itemEmail', 'Email'], ['itemUsername', 'Username'], ['email', 'Email (legacy)'],
      ['username', 'Username (legacy)'], ['password', 'Password'],
    ] as const) {
      const value = optionalText(content[key], `${path}.data.content.${key}`);
      add(label, value);
      if (key === 'password' && /[\s\p{C}]/u.test(value)) {
        add('Password (JSON string; includes surrounding quotes)', jsonString(value));
        warnings.push('Password contains whitespace or control characters. Use its JSON string to disambiguate exact characters.');
      }
      delete remaining[key];
    }
    if (content.urls !== undefined) {
      array(content.urls, `${path}.data.content.urls`).forEach((value, index) => {
        add('URL', text(value, `${path}.data.content.urls[${index}]`));
      });
      delete remaining.urls;
    }
    if (content.autofillUrls !== undefined) {
      const urls = array(content.autofillUrls, `${path}.data.content.autofillUrls`);
      urls.forEach((value, index) => {
        const autofill = object(value, `${path}.data.content.autofillUrls[${index}]`);
        const url = text(autofill.url, `${path}.data.content.autofillUrls[${index}].url`);
        if (!fields.some((field) => field.label === 'URL' && field.value === url)) add('URL', url);
      });
      delete remaining.autofillUrls;
    }
    if (content.passkeys !== undefined) {
      if (array(content.passkeys, `${path}.data.content.passkeys`).length) {
        warnings.push('Passkeys are NOT recoverable from this paper backup. Keep a separate supported backup.');
      }
      delete remaining.passkeys;
    }
    delete remaining.totpUri;
  }
  add('Alias email', optionalText(item.aliasEmail, `${path}.aliasEmail`));
  if (knownType) addAll(flatten(remaining, ''));
  else if (Object.keys(remaining).length) add('Content / additional fields (JSON)', JSON.stringify(remaining, null, 2));
  add('Notes', optionalText(metadata.note, `${path}.data.metadata.note`));
  if (data.extraFields !== undefined) {
    addAll(flatten(array(data.extraFields, `${path}.data.extraFields`), 'Custom'));
  }
  const otherData = Object.fromEntries(
    Object.entries(data).filter(([key]) => !['type', 'content', 'metadata', 'extraFields', 'platformSpecific'].includes(key)),
  );
  if (Object.keys(otherData).length) {
    add('Additional item data (JSON)', JSON.stringify(otherData, null, 2));
    warnings.push('Additional item data retained as JSON. Check this entry manually.');
  }
  if (item.files !== undefined && array(item.files, `${path}.files`).length) {
    warnings.push('File attachments are NOT included. Back up the original files separately.');
  }
  const contentOtps = await collectOtps(content, `${path}.data.content`, name, '2FA');
  const customOtps = await collectOtps(data.extraFields, `${path}.data.extraFields`, name, 'Custom 2FA');
  fields.push(...contentOtps.retained, ...customOtps.retained);
  warnings.push(...contentOtps.warnings, ...customOtps.warnings);
  return {
    name, type, fields, warnings,
    folder: folderName(vault, item.folderId, path, warnings),
    otps: [...contentOtps.otps, ...customOtps.otps],
    failedOtps: contentOtps.failed + customOtps.failed,
  };
}

export async function convert(source: string): Promise<Backup> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(source.replace(/^\uFEFF/, ''));
  } catch {
    throw new Error('Invalid JSON. Supply the unencrypted Proton Pass data.json, not a ZIP, CSV, or PGP file.');
  }
  const root = object(parsed, 'export');
  const version = text(root.version, 'export.version');
  const vaultData = object(root.vaults, 'export.vaults');
  const vaults: Vault[] = [];
  for (const [index, value] of Object.values(vaultData).entries()) {
    const path = `vaults[${index}]`;
    const raw = object(value, path);
    const name = text(raw.name, `${path}.name`);
    const items = array(raw.items, `${path}.items`);
    const entries: Entry[] = [];
    for (const [i, item] of items.entries()) {
      const candidate = object(item, `${path}.items[${i}]`);
      if (candidate.state === 2) continue;
      entries.push(await entry(candidate, raw, `${path}.items[${i}]`));
    }
    vaults.push({ name, entries });
  }
  const entries = vaults.flatMap((vault) => vault.entries);
  return {
    version, vaults, itemCount: entries.length,
    otpCount: entries.reduce((sum, item) => sum + item.otps.length, 0),
    failedOtpCount: entries.reduce((sum, item) => sum + item.failedOtps, 0),
    warningCount: entries.reduce((sum, item) => sum + item.warnings.length, 0),
  };
}
