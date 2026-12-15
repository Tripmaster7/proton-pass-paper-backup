# Proton Pass paper backup

A small, local TypeScript CLI that turns an **unencrypted Proton Pass JSON export**
into one self-contained, printable HTML document with authenticator setup QR codes.
No server, account, browser JavaScript, remote fonts, or runtime network requests.
This project is not affiliated with Proton and has not been independently security audited.

## Requirements and setup

- Node.js **22.18 or newer** and npm.
- Run in a private, non-cloud-synced directory on a trusted computer.

```powershell
npm ci
npm run build
```

Dependency installation needs network access; conversion itself works offline.

## Convert and print

Export **JSON** from Proton Pass. If you have an unencrypted ZIP export, extract it
locally and use the `data.json` inside its `Proton Pass` folder. This tool does not
open ZIP, CSV, or encrypted PGP exports; decrypt encrypted exports separately with
a trusted local tool.

```powershell
node .\dist\passpaper.js "D:\private\Proton Pass\data.json" --output "D:\private\backup.html"
```

Or run TypeScript directly, without building:

```powershell
npm start -- "D:\private\data.json" -o "D:\private\backup.html"
```

After installing the package globally or linking it, the same entry point is
available as the shorter command:

```powershell
passpaper "D:\private\data.json" -o "D:\private\backup.html"
```

The destination is required and **must not exist**. Input is validated and QR codes
are generated before output is created. Errors use a nonzero exit code.
Logs contain counts and structural errors, not credential values.

Open the HTML locally in a browser and print:

1. Use **100% / actual size**, initially A4 portrait. Disable browser headers and
   footers (which may reveal the local file path).
2. Check the entire print preview for clipping, missing fields, and page breaks.
   Long entries can span pages; browsers cannot always keep oversized entries together.
3. Print to a trusted local printer, not a cloud printing service.
4. Scan **every** printed QR with a trusted authenticator and verify its generated
   code matches Proton Pass. For HOTP, be careful not to advance counters on the
   production account while testing. Authenticator support for non-default settings varies.

### Safe demonstration

The included example is entirely synthetic and contains a public test secret:

```powershell
node .\dist\passpaper.js .\examples\demo.json -o .\demo.html
Start-Process .\demo.html
```

Never use its passwords or secret for an actual account.

## What is preserved

- Vault grouping and folder paths; entries remain in export order.
- Login email (`itemEmail`), username (`itemUsername`), password, and URLs.
  Legacy `email`/`username` fields are also displayed if present.
- Notes, aliases, custom fields, and non-login content. Rich/non-login fields
  and newer `autofillUrls` are printed as formatted JSON to avoid silently
  discarding values or URL modes.
- TOTP and HOTP setup URIs in content and custom fields, including nested sections.
  QR codes encode the **original URI unchanged**; the written secret and algorithm,
  digits, period/counter, and URI provide manual recovery information.
  Bare Base32 values become standard TOTP URIs (SHA1, six digits, 30 seconds).
- Trashed entries, explicitly labelled. Nothing is filtered out by default.
- Password whitespace is not trimmed. Passwords containing whitespace/control
  characters additionally receive a JSON-string representation for disambiguation.
  JSON quotes and escapes are notation, not literal password characters.

QR codes have a four-module quiet zone, error correction M, and at least 0.5 mm
per module at actual print size. Dense codes grow rather than being squeezed
into an unreadably small box. Test the physical printout with your scanner.

## Limits and failure behavior

- This is a **human-readable recovery aid**, not an importable vault export.
- **Passkeys and attachment contents are not backed up.** Entries declaring them
  receive warnings. Exports made without attachments may not declare existing files;
  keep a separate file backup regardless.
- Alias addresses are reference information; restoring an alias service requires
  its provider/account.
- Unknown item types retain their content as JSON with a warning.
- Malformed fields and invalid/unsupported OTP settings fail conversion rather
  than silently producing incomplete recovery codes. Supported OTP algorithms
  are SHA1/SHA256/SHA512, with six or eight digits. Steam and other proprietary OTP
  formats are not supported.
- The export `version` is an application version, not a fixed schema version.
  Validation is structural; new upstream formats may require updates. Metadata IDs
  and app-specific autofill configuration are not intended for paper restoration.
- Very large exports are held in memory. Long text and unusual Unicode/control
  characters require manual inspection; font availability and printer behavior vary.

Keep the original **encrypted digital export** as the authoritative backup.

## Security

The input JSON and output HTML contain **plaintext secrets**. Paper containing
passwords and 2FA secrets grants both factors to whoever obtains it.

- Use a private, non-synced folder. The CLI requests owner-only file permissions on
  POSIX; **Windows users must enforce privacy with the folder's NTFS permissions**.
- Review code and dependencies before processing real secrets. Do not upload exports
  to websites, this repository, chat, or issue reports.
- Generated HTML escapes input, contains no scripts or clickable external links,
  embeds PNG QR codes, and includes a restrictive Content Security Policy.
- Printers, print spools, browser sessions, snapshots, backups, and saved PDFs can
  retain copies. Avoid shared printers and protect the printer/spool environment.
- Store paper in a safe or other access-controlled location. Consider keeping
  passwords and second factors separately if your threat model requires it.
- Remove unnecessary plaintext copies afterward. Ordinary deletion does **not**
  guarantee secure erasure, especially on SSDs or backed-up/synced storage.
- The Git ignore rules help exclude generated HTML/PDF and export JSON, but are
  not a substitute for checking everything before committing.

## Development

```powershell
npm test
```

Tests use synthetic credentials, decode generated PNG QR codes back into exact
setup URIs, check HTML escaping and whitespace handling, and exercise CLI failures
and overwrite protection. No real vault is needed.

The input structure follows Proton's public
[export types](https://github.com/ProtonMail/WebClients/blob/main/packages/pass/lib/export/types.ts),
[export selector](https://github.com/ProtonMail/WebClients/blob/main/packages/pass/store/selectors/export.ts),
and [item definitions](https://github.com/ProtonMail/WebClients/blob/main/packages/pass/types/data/items.ts).
