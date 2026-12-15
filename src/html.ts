import type { Backup, Entry, Otp } from './converter.ts';

function escape(value: string): string {
  return value.replace(/[&<>"'\r]/g, (char) => {
    switch (char) {
      case '&': return '&amp;';
      case '<': return '&lt;';
      case '>': return '&gt;';
      case '"': return '&quot;';
      case '\r': return '&#13;';
      default: return '&#39;';
    }
  });
}

function renderOtp(otp: Otp): string {
  return `<figure>
    <figcaption>${escape(otp.label)}</figcaption>
    <img alt="Authenticator setup QR code" src="${escape(otp.image)}"
      style="width:${otp.sizeMm}mm;height:${otp.sizeMm}mm">
    <div class="secret">${escape(otp.secret)}</div>
    <p>${escape(otp.settings)}</p>
    <div class="setup-uri"><p>Setup URI (manual recovery)</p><pre><span>${escape(otp.uri)}</span></pre></div>
  </figure>`;
}

function renderEntry(entry: Entry, number: number): string {
  return `<article>
    <h3><span class="number">${number}.</span> ${escape(entry.name || '(unnamed)')}
      <span class="kind">${escape(entry.type)}</span></h3>
    ${entry.folder ? `<p>Folder: ${escape(entry.folder)}</p>` : ''}
    ${entry.warnings.map((warning) => `<p class="warning">${escape(warning)}</p>`).join('')}
    <div class="body">
      <dl>${entry.fields.map((field) => `<div class="field"><dt>${escape(field.label)}</dt><dd><pre><span>${escape(field.value)}</span></pre></dd></div>`).join('')}</dl>
      ${entry.otps.length ? `<div class="otps">${entry.otps.map(renderOtp).join('')}</div>` : ''}
    </div>
  </article>`;
}

function renderWarnings(backup: Backup): string {
  let number = 0;
  const items = backup.vaults.flatMap((vault) => vault.entries.flatMap((entry) => {
    number += 1;
    return entry.warnings.map((warning) =>
      `<li>${number}. <strong>${escape(entry.name || '(unnamed)')}</strong> (${escape(vault.name)}): ${escape(warning)}</li>`);
  }));
  return `<section class="all-warnings"><h2>All warnings (${items.length})</h2>
${items.length ? `<ul>${items.join('\n')}</ul>` : '<p>No warnings.</p>'}</section>`;
}

function renderHead(title: string, style: string): string {
  return `<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>${escape(title)}</title>
<style>${style}</style>
</head>`;
}

const backupStyle = `
  @page { size: A4; margin: 7mm; }
  * { box-sizing: border-box; }
  body { margin: 0 auto; padding: 4mm; max-width: 210mm; color: #111; background: white; font: 9pt/1.25 Arial, sans-serif; }
  p { margin: 1mm 0; }
  h1 { font-size: 16pt; margin: 0; }
  h2 { font-size: 12pt; border-bottom: 1px solid #111; margin: 4mm 0 2mm; }
  h3 { font-size: 10pt; margin: 0 0 1mm; overflow-wrap: anywhere; }
  .kind { font-size: 8pt; font-weight: normal; border: 1px solid; padding: .3mm 1mm; }
  .number { font-weight: normal; }
  .warning { border-left: .8mm solid #111; padding: 1mm 2mm; font-weight: bold; }
  article { border: 1px solid #777; padding: 2mm; margin-bottom: 2mm; break-inside: auto; page-break-inside: auto; }
  .body { display: flex; flex-wrap: wrap; gap: 2mm; align-items: flex-start; }
  dl { flex: 1 1 75mm; min-width: 0; margin: 0; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); column-gap: 3mm; }
  .field { margin-bottom: 1mm; break-inside: avoid; }
  dt, figcaption { font-weight: bold; font-size: 8pt; }
  dd { margin: 0; }
  pre, .secret { white-space: pre-wrap; overflow-wrap: anywhere; font: 8.5pt/1.2 Consolas, "Liberation Mono", monospace; font-variant-ligatures: none; tab-size: 4; }
  pre { margin: .3mm 0 0; }
  .otps { flex: 0 1 auto; min-width: 0; max-width: 100%; }
  figure { margin: 0 0 1mm; max-width: 100%; width: min-content; min-width: 40mm; break-inside: avoid; }
  img { display: block; image-rendering: pixelated; }
  figure p { font-size: 8pt; margin: .5mm 0; }
  figure pre { font-size: 7pt; }
  .instructions { font-size: 8pt; }
  footer { margin-top: 2mm; font-size: 8pt; border-top: 1px solid; }
  @media screen { body { background: #fff; } html { background: #eee; padding: 4mm 0; } }
  @media print {
    body { max-width: none; padding: 0; }
    h2, h3 { break-after: avoid; }
    .instructions { border: 1px dashed; padding: 1mm; }
    .setup-uri { display: none; }
  }
  .all-warnings ul { margin: 0; padding: 0; list-style: none; }
  .all-warnings li { margin-bottom: 1mm; overflow-wrap: anywhere; break-inside: avoid; }
`;

const otpStyle = `
  @page { size: A4; margin: 7mm; }
  * { box-sizing: border-box; }
  body { margin: 0 auto; padding: 4mm; max-width: 210mm; color: #111; background: white; font: 8pt/1.25 Arial, sans-serif; }
  h1 { font-size: 12pt; margin: 0; }
  h2 { font-size: 10pt; margin: 4mm 0 1mm; }
  p { margin: 1mm 0 3mm; }
  .codes { display: flex; flex-wrap: wrap; gap: 4mm 8mm; align-items: flex-start; }
  figure { margin: 0; break-inside: avoid; }
  img { display: block; image-rendering: pixelated; }
  figcaption, li { overflow-wrap: anywhere; }
  figcaption { text-align: center; }
  @media print { body { max-width: none; padding: 0; } }
`;

// The entry name is only a fallback: a code without any label could not be identified.
function entryLabel(entry: Entry): string {
  const urls = entry.fields.filter((field) => field.label === 'URL').map((field) => escape(field.value));
  const title = urls.join('<br>') || escape(entry.name || '(unnamed)');
  // Many logins have only an email address, which then serves as the username.
  const user = ['Username', 'Username (legacy)', 'Email', 'Email (legacy)']
    .map((label) => entry.fields.find((field) => field.label === label)?.value)
    .find((value) => value?.trim());
  return user ? `${title}<br><strong>${escape(user)}</strong>` : title;
}

export function renderOtpHtml(backup: Backup): string {
  const entries = backup.vaults.flatMap((vault) => vault.entries);
  const codes = entries.flatMap((entry) => entry.otps.map((otp) =>
    `<figure style="width:${otp.sizeMm}mm"><img alt="Authenticator setup QR code" src="${escape(otp.image)}"
  style="width:${otp.sizeMm}mm;height:${otp.sizeMm}mm"><figcaption>${entryLabel(entry)}</figcaption></figure>`));
  const failed = entries.filter((entry) => entry.failedOtps > 0);
  return `<!doctype html>
<html lang="en">
${renderHead('Proton Pass - confidential OTP codes', otpStyle)}
<body>
<h1>OTP setup codes (${codes.length})</h1>
<p><strong>CONFIDENTIAL - anyone who scans these codes can generate your 2FA codes.</strong> Print at 100% / actual size.</p>
<div class="codes">
${codes.join('\n')}
</div>
${failed.length ? `<h2>No QR code possible (${backup.failedOtpCount}) - see the full backup</h2>
<ul>${failed.map((entry) => `<li>${entryLabel(entry)}</li>`).join('')}</ul>` : ''}
</body>
</html>`;
}

export function renderHtml(backup: Backup): string {
  let number = 0;
  return `<!doctype html>
<html lang="en">
${renderHead('Proton Pass - confidential paper backup', backupStyle)}
<body>
<header>
  <h1>Proton Pass paper backup</h1>
  <p class="warning">CONFIDENTIAL - plaintext passwords and 2FA secrets. Anyone holding this backup may access your accounts.</p>
  <p>${backup.itemCount} entries / ${backup.otpCount} authenticator QR codes / ${backup.warningCount} entry warnings.
    Export app version: ${escape(backup.version)}. Generated: ${escape(new Date().toISOString())}.</p>
  <p class="instructions">Print at 100% / actual size, with browser headers and footers disabled.
    A4 is the default; check the preview when changing paper size. Inspect every page for clipping.
    Long entries may span pages. Password whitespace is significant.
    In values labelled JSON, \\\\ means one backslash, \\" a double quote, \\n a line break and \\uXXXX a Unicode character.
    Scan each QR with a trusted authenticator and compare codes before relying on this backup.
    Written secrets and OTP settings provide a manual fallback; full setup URIs are hidden from print to save paper.</p>
  <p>This is a human-readable recovery aid, NOT an importable vault backup.
    Passkeys and attachments are not recoverable here; aliases require the original provider.
    Keep an encrypted digital export too.     Trashed entries are excluded.</p>
</header>
${backup.vaults.map((vault) => `<section><h2>${escape(vault.name)} (${vault.entries.length})</h2>${
    vault.entries.length ? vault.entries.map((entry) => renderEntry(entry, ++number)).join('\n') : '<p>Empty vault.</p>'
  }</section>`).join('\n')}
${renderWarnings(backup)}
<footer>Store securely, away from the devices this backup protects. Protect or remove all plaintext digital copies and print jobs.</footer>
</body>
</html>`;
}
