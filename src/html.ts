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
    <div><p>Setup URI (manual recovery)</p><pre><span>${escape(otp.uri)}</span></pre></div>
  </figure>`;
}

function renderEntry(entry: Entry, number: number): string {
  return `<article>
    <h3><span class="number">${number}.</span> ${escape(entry.name || '(unnamed)')}
      <span class="kind">${escape(entry.type)}${entry.trashed ? ' / TRASHED' : ''}</span></h3>
    ${entry.folder ? `<p>Folder: ${escape(entry.folder)}</p>` : ''}
    ${entry.warnings.map((warning) => `<p class="warning">${escape(warning)}</p>`).join('')}
    <div class="body">
      <dl>${entry.fields.map((field) => `<div class="field"><dt>${escape(field.label)}</dt><dd><pre><span>${escape(field.value)}</span></pre></dd></div>`).join('')}</dl>
      ${entry.otps.length ? `<div class="otps">${entry.otps.map(renderOtp).join('')}</div>` : ''}
    </div>
  </article>`;
}

export function renderHtml(backup: Backup): string {
  let number = 0;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>Proton Pass - confidential paper backup</title>
<style>
  @page { size: A4; margin: 12mm; }
  * { box-sizing: border-box; }
  body { margin: 0 auto; padding: 8mm; max-width: 210mm; color: #111; background: white; font: 10pt/1.45 Arial, sans-serif; }
  h1 { font-size: 21pt; margin: 0; }
  h2 { font-size: 15pt; border-bottom: 2px solid #111; margin: 10mm 0 4mm; }
  h3 { font-size: 12pt; margin: 0 0 3mm; overflow-wrap: anywhere; }
  .kind { font-size: 9pt; font-weight: normal; border: 1px solid; padding: 1mm 2mm; }
  .number { font-weight: normal; }
  .warning { border-left: 1mm solid #111; padding: 2mm 3mm; font-weight: bold; }
  article { border: 1px solid #777; padding: 4mm; margin-bottom: 5mm; break-inside: avoid; page-break-inside: avoid; }
  .body { display: flex; flex-wrap: wrap; gap: 5mm; align-items: flex-start; }
  dl { flex: 1 1 65mm; min-width: 0; margin: 0; }
  .field { margin-bottom: 3mm; break-inside: avoid; }
  dt, figcaption { font-weight: bold; font-size: 9pt; }
  dd { margin: 0; }
  pre, .secret { white-space: pre-wrap; overflow-wrap: anywhere; font: 10pt/1.45 Consolas, "Liberation Mono", monospace; font-variant-ligatures: none; tab-size: 4; }
  pre { margin: 1mm 0 0; }
  .otps { flex: 0 1 auto; min-width: 0; max-width: 100%; }
  figure { margin: 0 0 4mm; max-width: 100%; width: min-content; min-width: 45mm; break-inside: avoid; }
  img { display: block; image-rendering: pixelated; }
  figure p { font-size: 9pt; margin: 1mm 0; }
  figure pre { font-size: 8pt; }
  .instructions { font-size: 9pt; }
  footer { margin-top: 6mm; font-size: 9pt; border-top: 1px solid; }
  @media screen { body { background: #fff; } html { background: #eee; padding: 8mm 0; } }
  @media print {
    body { max-width: none; padding: 0; }
    h2, h3 { break-after: avoid; }
    .instructions { border: 1px dashed; padding: 3mm; }
  }
</style>
</head>
<body>
<header>
  <h1>Proton Pass paper backup</h1>
  <p class="warning">CONFIDENTIAL - plaintext passwords and 2FA secrets. Anyone holding this backup may access your accounts.</p>
  <p>${backup.itemCount} entries / ${backup.otpCount} authenticator QR codes / ${backup.warningCount} entry warnings.
    Export app version: ${escape(backup.version)}. Generated: ${escape(new Date().toISOString())}.</p>
  <p class="instructions">Print at 100% / actual size, with browser headers and footers disabled.
    A4 is the default; check the preview when changing paper size. Inspect every page for clipping.
    Long entries may span pages. Password whitespace is significant.
    Scan each QR with a trusted authenticator and compare codes before relying on this backup.
    Setup URIs are included as a manual recovery fallback.</p>
  <p>This is a human-readable recovery aid, NOT an importable vault backup.
    Passkeys and attachments are not recoverable here; aliases require the original provider.
    Keep an encrypted digital export too. Trashed entries, when present, are included and labelled.</p>
</header>
${backup.vaults.map((vault) => `<section><h2>${escape(vault.name)} (${vault.entries.length})</h2>${
    vault.entries.length ? vault.entries.map((entry) => renderEntry(entry, ++number)).join('\n') : '<p>Empty vault.</p>'
  }</section>`).join('\n')}
<footer>Store securely, away from the devices this backup protects. Protect or remove all plaintext digital copies and print jobs.</footer>
</body>
</html>`;
}
