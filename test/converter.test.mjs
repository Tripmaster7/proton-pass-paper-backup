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
import { renderHtml } from '../dist/html.js';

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
  assert.match(entry.fields.find((field) => field.label === 'Custom fields (JSON)').value, /DEMO-1111\\nDEMO-2222/);
  assert.match(entry.fields.find((field) => field.label.startsWith('Content')).value, /other\.example\.com/);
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
    (data) => { login(data).data.content.totpUri = 'secret-value-not-base32'; },
    (data) => { login(data).data.content.totpUri = 'otpauth://totp/Test?secret=GEZDGNBV&secret=GEZDGNBV'; },
    (data) => { login(data).data.content.totpUri = 'otpauth://totp/Test?secret=GEZDGNBV&period=0'; },
    (data) => { login(data).data.content.totpUri = 'otpauth://totp/Test?secret=GEZDGNBV&algorithm=MD5'; },
    (data) => { login(data).data.content.totpUri = 'otpauth://hotp/Test?secret=GEZDGNBV'; },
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

test('unsupported recovery material and item types are explicit, trash is retained', async () => {
  const data = fixture();
  login(data).files = ['attachment.pdf'];
  login(data).data.content.passkeys = [{ content: 'PRIVATE-PASSKEY-MATERIAL' }];
  login(data).state = 2;
  data.vaults['demo-vault'].items[1].data.type = 'future-type';
  data.vaults['demo-vault'].items[1].data.content = { futureSecret: 'retained' };
  const backup = await convert(JSON.stringify(data));
  assert.equal(backup.itemCount, 2);
  assert.equal(backup.warningCount, 3);
  const html = renderHtml(backup);
  assert.match(html, /Passkeys are NOT recoverable/);
  assert.match(html, /attachments are NOT included/);
  assert.match(html, /TRASHED/);
  assert.match(html, /retained/);
  assert.doesNotMatch(html, /PRIVATE-PASSKEY-MATERIAL/);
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
  data.vaults.empty = { name: 'Empty', items: [] };
  const backup = await convert('\uFEFF' + JSON.stringify(data));
  assert.equal(backup.otpCount, 0);
  assert.match(renderHtml(backup), /Empty vault/);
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
