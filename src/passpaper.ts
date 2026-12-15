#!/usr/bin/env node
import { open, readFile, unlink } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { convert } from './converter.ts';
import { renderHtml } from './html.ts';

const help = `Usage: passpaper <data.json> --output <backup.html>

Convert an unencrypted Proton Pass JSON export to self-contained printable HTML.
Everything runs locally. No network requests are made.

  --output, -o   Required destination. Existing files are never overwritten.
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
      options: { output: { type: 'string', short: 'o' }, help: { type: 'boolean', short: 'h' } },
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
  process.stderr.write('Warning: the generated HTML contains plaintext passwords and 2FA secrets.\n');
  let source: string;
  try {
    source = await readFile(input, 'utf8');
  } catch (error) {
    throw new Error(`Unable to read input (${code(error)}).`);
  }
  const backup = await convert(source);
  const html = renderHtml(backup);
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
  process.stdout.write(`Created backup: ${backup.itemCount} entries, ${backup.otpCount} QR codes, ${backup.warningCount} entry warnings.\n`);
  if (backup.warningCount) {
    process.stderr.write('Review the warnings printed beside affected entries before relying on this backup.\n');
  }
}

main().catch((error: unknown) => {
  process.stderr.write(`Error: ${error instanceof Error ? error.message : 'Unexpected conversion failure.'}\n`);
  process.exitCode = 1;
});
