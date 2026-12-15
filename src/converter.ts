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
  trashed: boolean;
  folder: string;
  fields: Field[];
  otps: Otp[];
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
  return value === undefined ? '' : text(value, path);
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

async function collectOtps(value: unknown, path: string, name: string, label: string): Promise<Otp[]> {
  if (value === null || typeof value !== 'object') return [];
  const results: Otp[] = [];
  const members = Array.isArray(value) ? value.entries() : Object.entries(value);
  for (const [key, child] of members) {
    const childPath = `${path}.${key}`;
    if (key === 'passkeys') continue;
    if (key === 'totpUri') {
      const uri = text(child, childPath);
      if (uri !== '') results.push(await otp(uri, label, name, childPath));
    } else {
      results.push(...await collectOtps(child, childPath, name, `${label} / ${key}`));
    }
  }
  return results;
}

function folderName(vault: JsonObject, folderId: unknown, path: string): string {
  if (folderId === undefined || folderId === null || folderId === '') return '';
  const id = text(folderId, `${path}.folderId`);
  const folders = array(vault.folders, `${path}.vault.folders`);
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
    if (!folder) invalid(path, 'item references a missing folder');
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
  if (!['login', 'note', 'alias', 'creditCard', 'identity', 'sshKey', 'wifi', 'custom'].includes(type)) {
    warnings.push('Unrecognized item type: content retained as JSON. Check this entry manually.');
  }
  if (item.state !== undefined && item.state !== 1 && item.state !== 2) {
    invalid(`${path}.state`, 'unsupported item state');
  }
  const fields: Field[] = [];
  const add = (label: string, value: string) => {
    if (value !== '') fields.push({ label, value });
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
        const exact = JSON.stringify(value).replace(/[^\x20-\x7e]/gu, (character) =>
          character.split('').map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''));
        add('Password (JSON string; includes surrounding quotes)', exact);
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
    if (content.passkeys !== undefined) {
      if (array(content.passkeys, `${path}.data.content.passkeys`).length) {
        warnings.push('Passkeys are NOT recoverable from this paper backup. Keep a separate supported backup.');
      }
      delete remaining.passkeys;
    }
    delete remaining.totpUri;
  }
  add('Alias email', optionalText(item.aliasEmail, `${path}.aliasEmail`));
  if (Object.keys(remaining).length) add('Content / additional fields (JSON)', JSON.stringify(remaining, null, 2));
  add('Notes', optionalText(metadata.note, `${path}.data.metadata.note`));
  if (data.extraFields !== undefined) {
    const extras = array(data.extraFields, `${path}.data.extraFields`);
    if (extras.length) add('Custom fields (JSON)', JSON.stringify(extras, null, 2));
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
  return {
    name, type, fields, warnings,
    trashed: item.state === 2,
    folder: folderName(vault, item.folderId, path),
    otps: [
      ...await collectOtps(content, `${path}.data.content`, name, '2FA'),
      ...await collectOtps(data.extraFields, `${path}.data.extraFields`, name, 'Custom 2FA'),
    ],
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
    for (const [i, item] of items.entries()) entries.push(await entry(item, raw, `${path}.items[${i}]`));
    vaults.push({ name, entries });
  }
  const entries = vaults.flatMap((vault) => vault.entries);
  return {
    version, vaults, itemCount: entries.length,
    otpCount: entries.reduce((sum, item) => sum + item.otps.length, 0),
    warningCount: entries.reduce((sum, item) => sum + item.warnings.length, 0),
  };
}
