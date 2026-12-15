#!/usr/bin/env node
import { open, readFile, unlink } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { convert } from './converter.ts';
import { renderHtml, renderOtpHtml } from './html.ts';

const help = `Usage: passpaper <data.json> --output <backup.html> [--OTP]

Convert an unencrypted Proton Pass JSON export to self-contained printable HTML.
Everything runs locally. No network requests are made.

  --output, -o   Required destination. Existing files are never overwritten.
  --OTP          Only export a compact list of scannable OTP QR codes, each with
                 its website URL (or the entry name if it has no URL) and
                 username (or email if it has no username).
  --help, -h     Show this help.

The output contains PLAINTEXT passwords and 2FA secrets.
Use a private, non-synced directory and a trusted printer.
ZIP, PGP and CSV inputs are not supported; extract/decrypt data.json first.
`;

function code(error: unknown): string {
  return error instanceof Error && 'code' in error ? String(error.code) : 'UNKNOWN';
}

async function main(): Promise<void> {
  let args;
  try {
    args = parseArgs({
      options: {
        output: { type: 'string', short: 'o' },
        OTP: { type: 'boolean' },
        otp: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
      allowPositionals: true, strict: true,
    });
  } catch {
    throw new Error('Invalid command arguments. Run with --help for usage.');
  }
  if (args.values.help) {
    process.stdout.write(help);
    return;
  }
  const input = args.positionals[0];
  const output = args.values.output;
  if (args.positionals.length !== 1 || !input || !output) {
    throw new Error('Supply one JSON input and --output <backup.html>. Run with --help for usage.');
  }
  const otpOnly = args.values.OTP || args.values.otp;
  process.stderr.write(`Warning: the generated HTML contains plaintext ${otpOnly ? '' : 'passwords and '}2FA secrets.\n`);
  let bytes: Uint8Array;
  try {
    bytes = await readFile(input);
  } catch (error) {
    throw new Error(`Unable to read input (${code(error)}).`);
  }
  let source: string;
  try {
    // Non-fatal decoding would silently replace characters inside passwords.
    source = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error('Input is not valid UTF-8. Use the original, unmodified data.json. No output was generated.');
  }
  const backup = await convert(source);
  if (otpOnly && backup.otpCount + backup.failedOtpCount === 0) {
    throw new Error('The export contains no OTP entries. No output was generated.');
  }
  const html = otpOnly ? renderOtpHtml(backup) : renderHtml(backup);
  const handle = await open(output, 'wx', 0o600).catch((error: unknown) => {
    throw new Error(`Unable to create output (${code(error)}). Existing files are never overwritten.`);
  });
  try {
    await handle.writeFile(html, 'utf8');
    await handle.close();
  } catch (error) {
    try {
      await handle.close();
      await unlink(output);
    } catch (cleanupError) {
      throw new Error(`Output write failed (${code(error)}); cleanup failed (${code(cleanupError)}). Remove the incomplete output manually.`);
    }
    throw new Error(`Output write failed (${code(error)}). Incomplete output removed.`);
  }
  if (otpOnly) {
    process.stdout.write(`Created OTP list: ${backup.otpCount} QR codes.\n`);
    if (backup.failedOtpCount) {
      process.stderr.write(`${backup.failedOtpCount} OTP values could not be converted to a QR code. They are listed at the end; use the full backup for their setup values.\n`);
    }
    return;
  }
  process.stdout.write(`Created backup: ${backup.itemCount} entries, ${backup.otpCount} QR codes, ${backup.warningCount} entry warnings.\n`);
  if (backup.warningCount) {
    process.stderr.write('Review the warnings beside affected entries, also listed at the end, before relying on this backup.\n');
  }
}

main().catch((error: unknown) => {
  process.stderr.write(`Error: ${error instanceof Error ? error.message : 'Unexpected conversion failure.'}\n`);
  process.exitCode = 1;
});
