#!/usr/bin/env node
'use strict';

// Node-only command line entry for redact-sensitive. It is deliberately not
// imported by src/index.js, so the library stays free of Node built-ins and
// keeps working in browsers and Deno.

const fs = require('node:fs');
const { redact, PATTERNS } = require('../src/index.js');
const { version } = require('../package.json');

const NAME = 'redact-sensitive';
const EXIT_FAILURE = 1;
const EXIT_USAGE = 2;

class UsageError extends Error {}

function usage() {
  const names = PATTERNS.map((pattern) => pattern.name);
  const wrapped = [];
  let line = '  ';
  for (const name of names) {
    const next = line.trim() ? `${line}, ${name}` : `${line}${name}`;
    if (next.length > 78) {
      wrapped.push(`${line},`);
      line = `  ${name}`;
    } else {
      line = next;
    }
  }
  wrapped.push(line);

  return `Usage: ${NAME} [options] [file]

Redact sensitive data (emails, phone numbers, API keys, cards, ...) from a
file or from stdin and write the result to stdout. Input is passed through
unchanged except for the redacted spans.

Reads stdin when no file is given, or when the file is "-".

Options:
  --only <names>    Redact only these patterns (comma-separated)
  --except <names>  Redact everything except these patterns (comma-separated)
  -h, --help        Show this help
  --version         Show the version

The names are the same ones redact() accepts in options.only and
options.except. Both flags may be repeated; --only and --except can be
combined. Use "--" to end option parsing before a file name that starts
with "-".

Exit status: 0 on success, 1 if the input cannot be read or decoded,
2 for a usage error (unknown option, unknown pattern name, ...).

Examples:
  ${NAME} app.log
  ${NAME} --only email,ipv4 app.log > clean.log
  cat app.log | ${NAME} --except phone

Pattern names:
${wrapped.join('\n')}
`;
}

function addNames(list, value) {
  list.push(...value.split(','));
}

function parseArgs(argv) {
  const parsed = { only: [], except: [], file: undefined, help: false, version: false };
  let optionsEnded = false;
  const positional = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];

    if (optionsEnded || arg === '-' || !arg.startsWith('-')) {
      positional.push(arg);
      continue;
    }
    if (arg === '--') {
      optionsEnded = true;
      continue;
    }
    if (arg === '-h' || arg === '--help') {
      parsed.help = true;
      continue;
    }
    if (arg === '--version') {
      parsed.version = true;
      continue;
    }

    const eq = arg.indexOf('=');
    const flag = arg.startsWith('--') && eq !== -1 ? arg.slice(0, eq) : arg;
    if (flag === '--only' || flag === '--except') {
      let value;
      if (flag !== arg) {
        value = arg.slice(eq + 1);
      } else {
        const next = argv[i + 1];
        // Pattern names never start with "-", so a flag-looking token means
        // the value is missing rather than being a (bad) name.
        if (next === undefined || next.startsWith('-')) {
          throw new UsageError(`${flag} requires a comma-separated list of pattern names`);
        }
        value = next;
        i++;
      }
      addNames(flag === '--only' ? parsed.only : parsed.except, value);
      continue;
    }

    throw new UsageError(`unknown option: ${flag}`);
  }

  if (positional.length > 1) {
    throw new UsageError(`too many arguments: expected at most one file, got ${positional.length}`);
  }
  parsed.file = positional[0];
  return parsed;
}

// Reuse the library's own validation, so an unknown name fails with the same
// RangeError message redact() throws (it validates even for empty input).
function buildOptions(parsed) {
  const options = {};
  if (parsed.only.length) options.only = parsed.only;
  if (parsed.except.length) options.except = parsed.except;
  try {
    redact('', options);
  } catch (error) {
    if (error instanceof RangeError) throw new UsageError(error.message);
    throw error;
  }
  return options;
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks);
}

function readFile(file) {
  try {
    return fs.readFileSync(file);
  } catch (error) {
    throw new Error(`cannot read "${file}": ${error.message}`);
  }
}

// Strict decoding: redact() works on strings, so bytes that are not valid
// UTF-8 cannot round-trip. Refuse them instead of writing U+FFFD back out.
// ignoreBOM keeps a leading BOM in the text so it is written back unchanged.
function decode(buffer, source) {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buffer);
  } catch (error) {
    if (error && error.code === 'ERR_ENCODING_INVALID_ENCODED_DATA') {
      throw new Error(`${source} is not valid UTF-8; refusing to modify it`);
    }
    throw new Error(`cannot decode ${source}: ${error && error.message ? error.message : error}`);
  }
}

function write(stream, data) {
  return new Promise((resolve, reject) => {
    stream.write(data, (error) => (error ? reject(error) : resolve()));
  });
}

async function main(argv) {
  const parsed = parseArgs(argv);
  if (parsed.help) return write(process.stdout, usage());
  if (parsed.version) return write(process.stdout, `${version}\n`);

  const options = buildOptions(parsed);

  const fromStdin = parsed.file === undefined || parsed.file === '-';
  if (parsed.file === undefined && process.stdin.isTTY) {
    throw new UsageError('no input: give a file, pipe text on stdin, or use "-" to read from the terminal');
  }

  // The whole input is held in memory: redact() matches across line breaks
  // (private key blocks, `key =\n value`), so it is not safe to redact line
  // by line or chunk by chunk.
  const buffer = fromStdin ? await readStdin() : readFile(parsed.file);
  const text = decode(buffer, fromStdin ? 'stdin' : `"${parsed.file}"`);
  await write(process.stdout, Buffer.from(redact(text, options), 'utf8'));
}

// A closed pipe (`redact-sensitive app.log | head`) is not an error.
process.stdout.on('error', () => {});

main(process.argv.slice(2)).catch((error) => {
  if (error && error.code === 'EPIPE') return;
  if (error instanceof UsageError) {
    process.stderr.write(`${NAME}: ${error.message}\nTry '${NAME} --help' for usage.\n`);
    process.exitCode = EXIT_USAGE;
  } else {
    process.stderr.write(`${NAME}: ${error && error.message ? error.message : error}\n`);
    process.exitCode = EXIT_FAILURE;
  }
});
