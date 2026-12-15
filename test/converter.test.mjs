import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import jsQR from 'jsqr';
import { PNG } from 'pngjs';
import { convert } from '../dist/converter.js';
import { renderHtml, renderOtpHtml } from '../dist/html.js';

const demo = JSON.parse(await readFile(new URL('../examples/demo.json', import.meta.url), 'utf8'));
const fixture = () => structuredClone(demo);
const login = (data) => data.vaults['demo-vault'].items[0];
const command = fileURLToPath(new URL('../dist/passpaper.js', import.meta.url));

function decode(otp) {
  const png = PNG.sync.read(Buffer.from(otp.image.split(',')[1], 'base64'));
  const result = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
  assert.ok(result, 'QR must be decodable');
  return result.data;
}

test('real Proton field names, notes, custom fields and folder hierarchy survive conversion', async () => {
  const data = fixture();
  data.vaults['demo-vault'].folders.push({ folderId: 'child', parentFolderId: 'accounts', name: 'Mail' });
  login(data).folderId = 'child';
  login(data).data.content.autofillUrls = [{ url: 'https://other.example.com', mode: 1 }];
  const backup = await convert(JSON.stringify(data));
  assert.equal(backup.itemCount, 2);
  assert.equal(backup.otpCount, 1);
  const entry = backup.vaults[0].entries[0];
  assert.equal(entry.folder, 'Accounts / Mail');
  for (const [label, expected] of [
    ['Email', 'alice@example.com'], ['Username', 'alice-demo'],
    ['Password', 'Fake-Only-<&>-123!'], ['URL', 'https://example.com'],
  ]) {
    assert.equal(entry.fields.find((field) => field.label === label).value, expected);
  }
  assert.equal(entry.fields.find((field) => field.label === 'Custom / Recovery codes').value, 'DEMO-1111\nDEMO-2222');
  assert.equal(entry.fields.filter((field) => field.label === 'URL').map((field) => field.value).includes('https://other.example.com'), true);
  assert.ok(entry.fields.every((field) => !field.label.startsWith('Content')));
  assert.match(backup.vaults[0].entries[1].fields[0].value, /\n/);
});

test('QRs round-trip exact TOTP and HOTP URIs, including custom field OTPs', async () => {
  const data = fixture();
  const uri = 'otpauth://totp/Test:user?secret=GEZDGNBVGY3TQOJQ&issuer=Test&algorithm=SHA512&digits=8&period=60';
  const hotp = 'otpauth://hotp/Test:counter?secret=GEZDGNBVGY3TQOJQ&counter=42';
  login(data).data.content.totpUri = uri;
  login(data).data.extraFields.push({ fieldName: 'Secondary OTP', type: 'totp', data: { totpUri: hotp } });
  const backup = await convert(JSON.stringify(data));
  const otps = backup.vaults[0].entries[0].otps;
  assert.equal(otps.length, 2);
  assert.equal(decode(otps[0]), uri);
  assert.equal(decode(otps[1]), hotp);
  assert.match(otps[0].settings, /SHA512, 8 digits, every 60 seconds/);
  assert.match(otps[1].settings, /HOTP.*counter 42/);
});

test('bare Base32 secrets become standard authenticator URIs', async () => {
  const data = fixture();
  login(data).data.content.totpUri = 'gezdgnbvgy3tqojq';
  const backup = await convert(JSON.stringify(data));
  const otp = backup.vaults[0].entries[0].otps[0];
  const url = new URL(decode(otp));
  assert.equal(url.protocol, 'otpauth:');
  assert.equal(url.searchParams.get('secret'), 'GEZDGNBVGY3TQOJQ');
});

test('malformed structure and OTP data fail without leaking credential values', async () => {
  for (const mutate of [
    (data) => { data.vaults = []; },
    (data) => { login(data).data.content.password = 123; },
    (data) => { login(data).data.content.urls = [123]; },
    (data) => { data.vaults['demo-vault'].folders[0].parentFolderId = 'accounts'; },
  ]) {
    const data = fixture();
    mutate(data);
    await assert.rejects(convert(JSON.stringify(data)), (error) => {
      assert.doesNotMatch(error.message, /secret-value-not-base32|Fake-Only/);
      assert.match(error.message, /No output was generated/);
      return true;
    });
  }
  await assert.rejects(convert('{"password":"DO-NOT-LOG"'), (error) => {
    assert.doesNotMatch(error.message, /DO-NOT-LOG/);
    return true;
  });
});

test('unsupported and malformed OTP values are retained with warnings instead of stopping export', async () => {
  const data = fixture();
  const values = [
    'secret-value-not-base32',
    'otpauth://steam/Example?secret=GEZDGNBVGY3TQOJQ',
    'otpauth://totp/Test?secret=GEZDGNBV&secret=GEZDGNBV',
    'otpauth://totp/Test?secret=GEZDGNBV&period=0',
    'otpauth://totp/Test?secret=GEZDGNBV&algorithm=MD5',
    'otpauth://hotp/Test?secret=GEZDGNBV',
  ];
  for (const value of values) {
    const copy = fixture();
    login(copy).data.content.totpUri = value;
    const backup = await convert(JSON.stringify(copy));
    const item = backup.vaults[0].entries[0];
    assert.equal(item.otps.length, 0);
    assert.equal(item.warnings.length, 1);
    assert.equal(item.fields.find((field) => field.label.includes('no QR generated')).value, value);
    assert.match(renderHtml(backup), /unsupported or malformed/);
  }
});

test('HTML is self-contained and escapes malicious text without trimming credentials', async () => {
  const data = fixture();
  const password = '\n  <script>alert("x")</script>&\r\n\t ';
  login(data).data.content.password = password;
  login(data).data.metadata.name = '<img src="https://evil.example/collect">';
  login(data).data.content.urls = ['javascript:alert(1)'];
  const backup = await convert(JSON.stringify(data));
  const entry = backup.vaults[0].entries[0];
  assert.equal(entry.fields.find((field) => field.label === 'Password').value, password);
  assert.equal(entry.fields.find((field) => field.label.startsWith('Password (JSON')).value, JSON.stringify(password));
  const html = renderHtml(backup);
  assert.doesNotMatch(html, /<script|src="https:|href=|javascript:alert\(1\)"/);
  assert.match(html, /&lt;script&gt;/);
  assert.match(html, /<pre><span>\n  &lt;script/);
  assert.match(html, /&#13;\n/);
  assert.match(html, /default-src 'none'/);
  assert.match(html, /src="data:image\/png;base64,/);
});

test('unsupported recovery material and item types are explicit, trash is excluded', async () => {
  const data = fixture();
  login(data).files = ['attachment.pdf'];
  login(data).data.content.passkeys = [{ content: 'PRIVATE-PASSKEY-MATERIAL' }];
  login(data).state = 2;
  data.vaults['demo-vault'].items[1].data.type = 'future-type';
  data.vaults['demo-vault'].items[1].data.content = { futureSecret: 'retained' };
  const backup = await convert(JSON.stringify(data));
  assert.equal(backup.itemCount, 1);
  assert.equal(backup.warningCount, 1);
  const html = renderHtml(backup);
  assert.doesNotMatch(html, /Example Mail|Passkeys are NOT recoverable|attachments are NOT included|TRASHED/);
  assert.match(html, /retained/);
  assert.doesNotMatch(html, /PRIVATE-PASSKEY-MATERIAL/);
});

test('autofill URLs are displayed once without redundant JSON content', async () => {
  const data = fixture();
  login(data).data.content.autofillUrls = [
    { url: 'https://example.com', mode: 0 },
    { url: 'https://secondary.example.com', mode: 1 },
  ];
  const backup = await convert(JSON.stringify(data));
  const fields = backup.vaults[0].entries[0].fields;
  assert.deepEqual(fields.filter((field) => field.label === 'URL').map((field) => field.value), [
    'https://example.com',
    'https://secondary.example.com',
  ]);
  assert.ok(fields.every((field) => !field.label.startsWith('Content / additional fields')));
});

test('invisible Unicode and control characters have a visibly escaped exact password', async () => {
  const data = fixture();
  const password = 'a\u202eb\u0000\u00a0\ud83d\udd10';
  login(data).data.content.password = password;
  const backup = await convert(JSON.stringify(data));
  const fields = backup.vaults[0].entries[0].fields;
  const exact = fields.find((field) => field.label.startsWith('Password (JSON')).value;
  assert.match(exact, /\\u202e/);
  assert.match(exact, /\\u0000/);
  assert.match(exact, /\\u00a0/);
  assert.match(exact, /\\ud83d\\udd10/);
  assert.equal(JSON.parse(exact), password);
});

test('missing optional login fields and empty vaults are accepted', async () => {
  const data = fixture();
  login(data).data.content = {};
  delete login(data).data.extraFields;
  login(data).aliasEmail = null;
  login(data).folderId = null;
  data.vaults.empty = { name: 'Empty', items: [] };
  const backup = await convert('\uFEFF' + JSON.stringify(data));
  assert.equal(backup.otpCount, 0);
  assert.equal(backup.vaults[0].entries[0].folder, '');
  assert.ok(backup.vaults[0].entries[0].fields.every((field) => field.label !== 'Alias email'));
  assert.match(renderHtml(backup), /Empty vault/);
});

test('non-login and custom field values are printed literally under their names', async () => {
  const data = fixture();
  const item = data.vaults['demo-vault'].items[1];
  const key = '-----BEGIN-----\nAAAA\n-----END-----\n';
  item.data.type = 'wifi';
  item.data.content = {
    ssid: 'Home', password: 'a\\b"c', security: 2, privateKey: key,
    sections: [{
      sectionName: 'Router',
      sectionFields: [{ fieldName: 'Admin', type: 'hidden', data: { content: 'x\\y' } }],
    }],
  };
  item.data.extraFields = [
    { fieldName: 'PIN', type: 'hidden', data: { content: '12"34' } },
    { fieldName: 'Blank', type: 'text', data: { content: '' } },
    { fieldName: 'Mixed', type: 'text', data: { content: '', extra: 'kept' } },
    { fieldName: 'Expiry', type: 'timestamp', data: { timestamp: '2030-01-01' } },
    { fieldName: 'Backup login', type: 'totp', data: { totpUri: 'GEZDGNBVGY3TQOJQ' } },
  ];
  const backup = await convert(JSON.stringify(data));
  const entry = backup.vaults[0].entries[1];
  const values = Object.fromEntries(entry.fields.map((field) => [field.label, field.value]));
  delete values.Notes;
  assert.deepEqual(values, {
    Ssid: 'Home', Password: 'a\\b"c', Security: '2', 'Private key': key, 'Router / Admin': 'x\\y',
    'Custom / PIN': '12"34', 'Custom / Blank (empty)': '', 'Custom / Mixed / Extra': 'kept', 'Custom / Expiry / Timestamp': '2030-01-01',
  });
  assert.deepEqual(entry.warnings, []);
  assert.deepEqual(entry.otps.map((otp) => otp.label), ['Custom 2FA / Backup login']);
  assert.match(renderHtml(backup), /a\\b&quot;c/);
});

test('invisible characters in custom fields are flagged, ordinary text is not', async () => {
  const data = fixture();
  const hidden = 'a\u00a0b\u202ec';
  login(data).data.extraFields = [
    { fieldName: 'PIN', type: 'hidden', data: { content: hidden } },
    { fieldName: 'Address', type: 'text', data: { content: 'One Street\r\nTwo Town' } },
  ];
  const entry = (await convert(JSON.stringify(data))).vaults[0].entries[0];
  const exact = entry.fields.filter((field) => field.label.includes('(JSON string'));
  assert.equal(exact.length, 1);
  assert.equal(exact[0].value, '"a\\u00a0b\\u202ec"');
  assert.equal(entry.warnings.length, 1);
  assert.match(entry.warnings[0], /Custom \/ PIN/);
});

test('harmless OTP formatting differences are normalized and the original is kept', async () => {
  const bare = 'otpauth://totp/Example%20Mail?secret=GEZDGNBVGY3TQOJQ';
  for (const [value, expected] of [
    ['gezd gnbv gy3t qojq', bare],
    ['otpauth://totp/A?secret=GEZDGNBVGY3TQOJQ&algorithm=sha256', 'otpauth://totp/A?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA256'],
    ['OTPAUTH://TOTP/A?secret=GEZDGNBVGY3TQOJQ', 'otpauth://totp/A?secret=GEZDGNBVGY3TQOJQ'],
    ['otpauth://totp/My Bank:a?secret=GEZD GNBV%20GY3T+QOJQ&issuer=My Bank', 'otpauth://totp/My%20Bank:a?secret=GEZDGNBVGY3TQOJQ&issuer=My%20Bank'],
  ]) {
    const data = fixture();
    login(data).data.content.totpUri = value;
    const entry = (await convert(JSON.stringify(data))).vaults[0].entries[0];
    assert.equal(entry.otps.length, 1, value);
    assert.equal(decode(entry.otps[0]), expected);
    assert.equal(entry.fields.find((field) => field.label.includes('original value')).value, value);
    assert.deepEqual(entry.warnings, []);
  }
  const untouched = (await convert(JSON.stringify(demo))).vaults[0].entries[0];
  assert.equal(decode(untouched.otps[0]), login(demo).data.content.totpUri);
  assert.ok(untouched.fields.every((field) => !field.label.includes('original value')));
});

test('null OTPs are absent; odd states and missing folders only warn', async () => {
  const convertLogin = async (mutate) => {
    const data = fixture();
    mutate(login(data), data.vaults['demo-vault']);
    const backup = await convert(JSON.stringify(data));
    assert.equal(backup.itemCount, 2);
    return backup.vaults[0].entries[0];
  };
  const noOtp = await convertLogin((item) => { item.data.content.totpUri = null; });
  assert.equal(noOtp.otps.length, 0);
  assert.deepEqual(noOtp.warnings, []);
  for (const state of [null, 3]) {
    const entry = await convertLogin((item) => { item.state = state; });
    assert.equal(entry.warnings.length, 1);
    assert.match(entry.warnings[0], /item state/);
  }
  for (const [mutate, folder] of [
    [(item) => { item.folderId = 'gone'; }, ''],
    [(_, vault) => { delete vault.folders; }, ''],
    [(_, vault) => { vault.folders[0].parentFolderId = 'gone'; }, 'Accounts'],
  ]) {
    const entry = await convertLogin(mutate);
    assert.equal(entry.folder, folder);
    assert.equal(entry.warnings.length, 1);
    assert.match(entry.warnings[0], /Folder information is incomplete/);
  }
});

test('all warnings are listed at the end with their entry number', async () => {
  const data = fixture();
  login(data).data.content.passkeys = [{}];
  const note = data.vaults['demo-vault'].items[1];
  note.files = ['a.pdf'];
  note.data.metadata.name = '<b>Note</b>';
  const html = renderHtml(await convert(JSON.stringify(data)));
  const list = html.slice(html.indexOf('All warnings (2)'));
  assert.ok(html.indexOf('All warnings (2)') > html.lastIndexOf('</article>'));
  assert.match(list, /1\. <strong>Example Mail<\/strong>.*Passkeys are NOT/);
  assert.match(list, /2\. <strong>&lt;b&gt;Note&lt;\/b&gt;<\/strong>.*attachments are NOT/);
  assert.match(renderHtml(await convert(JSON.stringify(demo))), /No warnings\./);
});

test('OTP list contains only URLs, usernames and QR codes, and names OTPs without a QR code', async () => {
  const data = fixture();
  const note = data.vaults['demo-vault'].items[1];
  note.data.extraFields = [{ fieldName: 'x', type: 'totp', data: { totpUri: 'GEZDGNBVGY3TQOJQ' } }];
  const broken = structuredClone(login(demo));
  broken.data.content.urls = ['https://broken.example/?a=1&b=<2>'];
  broken.data.content.itemUsername = '';
  broken.data.content.itemEmail = 'b<ob@example.com';
  broken.data.content.totpUri = 'steam://BROKEN-VALUE';
  data.vaults['demo-vault'].items.push(broken);
  const backup = await convert(JSON.stringify(data));
  const html = renderOtpHtml(backup);
  assert.equal(html.match(/<img /g).length, 2);
  for (const otp of backup.vaults[0].entries.flatMap((entry) => entry.otps)) assert.ok(html.includes(otp.image));
  assert.match(html, /<figcaption>https:\/\/example\.com<br><strong>alice-demo<\/strong><\/figcaption>/);
  assert.match(html, /<figcaption>Emergency instructions<\/figcaption>/);
  assert.match(html, /No QR code possible \(1\)[^]*<li>https:\/\/broken\.example\/\?a=1&amp;b=&lt;2&gt;<br><strong>b&lt;ob@example\.com<\/strong><\/li>/);
  assert.doesNotMatch(html, /Fake-Only|alice@|GEZDGNBV|DEMO-1111|FAKE CREDENTIALS|Example Mail|BROKEN-VALUE/);
});

test('CLI --OTP writes the OTP list and refuses exports without OTPs', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'proton-paper-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const input = join(dir, 'input.json');
  await writeFile(input, JSON.stringify(demo));
  for (const flag of ['--OTP', '--otp']) {
    const output = join(dir, `list${flag === '--OTP' ? 1 : 2}.html`);
    const result = spawnSync(process.execPath, [command, input, '-o', output, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /OTP list: 1 QR codes/);
    assert.match(await readFile(output, 'utf8'), /OTP setup codes \(1\)/);
  }
  const data = fixture();
  login(data).data.content.totpUri = '';
  await writeFile(input, JSON.stringify(data));
  const output = join(dir, 'none.html');
  const result = spawnSync(process.execPath, [command, input, '-o', output, '--OTP'], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /no OTP entries/);
  await assert.rejects(readFile(output), { code: 'ENOENT' });
});

test('CLI rejects input that is not valid UTF-8 and accepts a UTF-8 BOM', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'proton-paper-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const input = join(dir, 'input.json');
  const output = join(dir, 'backup.html');
  const data = fixture();
  login(data).data.content.password = 'F\u00e4ke';
  await writeFile(input, Buffer.from(JSON.stringify(data), 'latin1'));
  const rejected = spawnSync(process.execPath, [command, input, '-o', output], { encoding: 'utf8' });
  assert.equal(rejected.status, 1);
  assert.match(rejected.stderr, /not valid UTF-8/);
  await assert.rejects(readFile(output), { code: 'ENOENT' });
  await writeFile(input, '\uFEFF' + JSON.stringify(data));
  const accepted = spawnSync(process.execPath, [command, input, '-o', output], { encoding: 'utf8' });
  assert.equal(accepted.status, 0, accepted.stderr);
  assert.match(await readFile(output, 'utf8'), /F\u00e4ke/);
});

test('CLI creates output, refuses overwrites and leaves no output after validation failure', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'proton-paper-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const input = join(dir, 'input.json');
  const output = join(dir, 'backup.html');
  await writeFile(input, JSON.stringify(demo));
  const first = spawnSync(process.execPath, [command, input, '-o', output], { encoding: 'utf8' });
  assert.equal(first.status, 0, first.stderr);
  assert.match(first.stdout, /2 entries, 1 QR codes/);
  assert.doesNotMatch(first.stdout + first.stderr, /alice|Fake-Only|GEZDGNBV/);
  const before = await readFile(output, 'utf8');
  const second = spawnSync(process.execPath, [command, input, '-o', output], { encoding: 'utf8' });
  assert.equal(second.status, 1);
  assert.match(second.stderr, /EEXIST/);
  assert.equal(await readFile(output, 'utf8'), before);
  const sameFile = spawnSync(process.execPath, [command, input, '-o', input], { encoding: 'utf8' });
  assert.equal(sameFile.status, 1);
  assert.match(sameFile.stderr, /EEXIST/);
  assert.deepEqual(JSON.parse(await readFile(input, 'utf8')), demo);
  await writeFile(input, 'broken JSON');
  const failedPath = join(dir, 'must-not-exist.html');
  const failed = spawnSync(process.execPath, [command, input, '-o', failedPath], { encoding: 'utf8' });
  assert.equal(failed.status, 1);
  await assert.rejects(readFile(failedPath), { code: 'ENOENT' });
  const missing = spawnSync(process.execPath, [command, join(dir, 'missing.json'), '-o', failedPath], { encoding: 'utf8' });
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /ENOENT/);
  const help = execFileSync(process.execPath, [command, '--help'], { encoding: 'utf8' });
  assert.match(help, /Usage:/);
});
