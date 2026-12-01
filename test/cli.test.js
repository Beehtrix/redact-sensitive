'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { redact } = require('../src/index.js');

// The CLI is Node-only (child_process), so skip under Deno / browsers.
const skip = typeof Deno !== 'undefined' ? 'CLI tests spawn Node processes' : false;

const ROOT = path.join(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'redact-sensitive.js');
const pkg = require('../package.json');

// Under Deno (`--allow-read` only) creating a directory would throw while the
// file loads, before the tests are skipped, so only set up when they will run.
const tmp = skip ? undefined : fs.mkdtempSync(path.join(os.tmpdir(), 'redact-cli-test-'));
if (!skip) test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

function run(args, input) {
  const result = spawnSync(process.execPath, [BIN, ...args], {
    input: input === undefined ? '' : input,
    cwd: tmp,
  });
  return {
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr.toString('utf8'),
  };
}

function writeTemp(name, content) {
  const file = path.join(tmp, name);
  fs.writeFileSync(file, content);
  return file;
}

const LOG = 'user ana@example.com from 203.0.113.42 phone 555-123-4567';

test('package.json wires up bin and ships it', { skip }, () => {
  assert.equal(pkg.bin['redact-sensitive'], 'bin/redact-sensitive.js');
  assert.ok(pkg.files.some((entry) => entry.replace(/\/$/, '') === 'bin'));
  assert.ok(fs.existsSync(BIN));
  assert.equal(fs.readFileSync(BIN, 'utf8').split('\n')[0], '#!/usr/bin/env node');
});

test('redacts a file argument and writes the result to stdout', { skip }, () => {
  const file = writeTemp('app.log', LOG);
  const result = run([file]);
  assert.equal(result.status, 0);
  assert.equal(result.stderr, '');
  assert.equal(result.stdout.toString('utf8'), redact(LOG));
  assert.equal(result.stdout.toString('utf8'), 'user [EMAIL] from [IP] phone [PHONE]');
});

test('reads stdin when no file is given', { skip }, () => {
  const result = run([], LOG);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.toString('utf8'), 'user [EMAIL] from [IP] phone [PHONE]');
});

test('reads stdin when the file argument is "-"', { skip }, () => {
  const result = run(['-'], LOG);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.toString('utf8'), 'user [EMAIL] from [IP] phone [PHONE]');
});

test('empty input gives empty output and exit code 0', { skip }, () => {
  const result = run([], '');
  assert.equal(result.status, 0);
  assert.equal(result.stdout.length, 0);
});

test('preserves bytes outside redacted spans: no added trailing newline, CRLF, BOM, non-ASCII', { skip }, () => {
  const cases = [
    LOG,
    LOG + '\n',
    LOG + '\r\n' + LOG + '\r\n',
    '\n\n' + LOG,
    '\uFEFFcafé ✓ ana@example.com\tend',
  ];
  for (const text of cases) {
    const expected = Buffer.from(redact(text), 'utf8');
    const fromFile = run([writeTemp('bytes.log', text)]);
    const fromStdin = run([], text);
    assert.deepEqual(fromFile.stdout, expected, JSON.stringify(text));
    assert.deepEqual(fromStdin.stdout, expected, JSON.stringify(text));
  }
});

test('redacts spans that cross line breaks, as redact() does on the whole text', { skip }, () => {
  const body = 'A'.repeat(64);
  const text = `before\n-----BEGIN PRIVATE KEY-----\n${body}\n${body}\n-----END PRIVATE KEY-----\nafter\n`;
  const result = run([], text);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.toString('utf8'), 'before\n[PRIVATE_KEY]\nafter\n');
});

test('--only keeps just the named patterns (space and = forms, repeated flag)', { skip }, () => {
  const spaced = run(['--only', 'email'], LOG);
  assert.equal(spaced.status, 0);
  assert.equal(spaced.stdout.toString('utf8'), 'user [EMAIL] from 203.0.113.42 phone 555-123-4567');

  const equals = run(['--only=email,ipv4'], LOG);
  assert.equal(equals.stdout.toString('utf8'), 'user [EMAIL] from [IP] phone 555-123-4567');

  const repeated = run(['--only', 'email', '--only', 'ipv4'], LOG);
  assert.equal(repeated.stdout.toString('utf8'), equals.stdout.toString('utf8'));
});

test('--except skips the named patterns', { skip }, () => {
  const result = run(['--except', 'email,phone'], LOG);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.toString('utf8'), 'user ana@example.com from [IP] phone 555-123-4567');

  const equals = run(['--except=email'], LOG);
  assert.equal(equals.stdout.toString('utf8'), 'user ana@example.com from [IP] phone [PHONE]');
});

test('--only and --except combine like redact({ only, except })', { skip }, () => {
  const result = run(['--only', 'email,ipv4', '--except', 'ipv4'], LOG);
  assert.equal(result.status, 0);
  assert.equal(
    result.stdout.toString('utf8'),
    redact(LOG, { only: ['email', 'ipv4'], except: ['ipv4'] })
  );
});

test('flags may come before or after the file, and "--" ends option parsing', { skip }, () => {
  const file = writeTemp('order.log', LOG);
  const expected = 'user [EMAIL] from 203.0.113.42 phone 555-123-4567';
  assert.equal(run([file, '--only', 'email']).stdout.toString('utf8'), expected);
  assert.equal(run(['--only', 'email', file]).stdout.toString('utf8'), expected);

  const dashed = writeTemp('-weird.log', LOG);
  const result = run(['--only', 'email', '--', path.basename(dashed)]);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.toString('utf8'), expected);
});

test('unknown pattern names fail the same way as redact()', { skip }, () => {
  let libraryMessage;
  try {
    redact('', { only: ['emial'] });
  } catch (error) {
    libraryMessage = error.message;
  }
  assert.match(libraryMessage, /Unknown name "emial" in options\.only/);

  const only = run(['--only', 'emial'], LOG);
  assert.notEqual(only.status, 0);
  assert.equal(only.stdout.length, 0);
  assert.ok(only.stderr.includes(libraryMessage), only.stderr);

  const except = run(['--except', 'email,nope'], LOG);
  assert.notEqual(except.status, 0);
  assert.equal(except.stdout.length, 0);
  assert.match(except.stderr, /Unknown name "nope" in options\.except/);

  const empty = run(['--only', ''], LOG);
  assert.notEqual(empty.status, 0);
  assert.match(empty.stderr, /Unknown name ""/);
});

test('unknown pattern is reported before the file is read', { skip }, () => {
  const result = run(['--only', 'emial', path.join(tmp, 'does-not-exist.log')]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Unknown name "emial"/);
});

test('unknown option fails with a clear message and usage hint', { skip }, () => {
  for (const flag of ['--nope', '-x', '--only-email=a']) {
    const result = run([flag], LOG);
    assert.notEqual(result.status, 0, flag);
    assert.equal(result.stdout.length, 0, flag);
    assert.match(result.stderr, /unknown option/i, flag);
    assert.ok(result.stderr.includes(flag.split('=')[0]), flag);
    assert.match(result.stderr, /--help/, flag);
  }
});

test('a flag that needs a value fails without one', { skip }, () => {
  for (const flag of ['--only', '--except']) {
    const result = run([flag], LOG);
    assert.notEqual(result.status, 0, flag);
    assert.equal(result.stdout.length, 0, flag);
    assert.match(result.stderr, new RegExp(`${flag}.*requires`, 'i'), flag);
  }
});

test('more than one file argument fails', { skip }, () => {
  const a = writeTemp('a.log', LOG);
  const b = writeTemp('b.log', LOG);
  const result = run([a, b]);
  assert.notEqual(result.status, 0);
  assert.equal(result.stdout.length, 0);
  assert.match(result.stderr, /too many|one file/i);
});

test('a missing file fails with a clear message and no output', { skip }, () => {
  const missing = path.join(tmp, 'missing.log');
  const result = run([missing]);
  assert.notEqual(result.status, 0);
  assert.equal(result.stdout.length, 0);
  assert.ok(result.stderr.includes(missing), result.stderr);
  assert.match(result.stderr, /ENOENT|no such file/i);
});

test('a directory instead of a file fails with a clear message', { skip }, () => {
  const result = run([tmp]);
  assert.notEqual(result.status, 0);
  assert.equal(result.stdout.length, 0);
  assert.match(result.stderr, /EISDIR|directory/i);
});

test('input that is not valid UTF-8 is refused rather than silently altered', { skip }, () => {
  const file = writeTemp('binary.log', Buffer.from([0x61, 0xff, 0xfe, 0x62]));
  const result = run([file]);
  assert.notEqual(result.status, 0);
  assert.equal(result.stdout.length, 0);
  assert.match(result.stderr, /utf-?8/i);
});

test('invalid UTF-8 on stdin is refused too', { skip }, () => {
  const result = run([], Buffer.from([0x61, 0xff]));
  assert.notEqual(result.status, 0);
  assert.equal(result.stdout.length, 0);
  assert.match(result.stderr, /stdin is not valid UTF-8/);
});

test('--help prints usage to stdout and exits 0', { skip }, () => {
  for (const flag of ['--help', '-h']) {
    const result = run([flag]);
    assert.equal(result.status, 0, flag);
    assert.equal(result.stderr, '', flag);
    const out = result.stdout.toString('utf8');
    assert.match(out, /usage/i);
    assert.match(out, /--only/);
    assert.match(out, /--except/);
  }
});

test('--version prints the package version', { skip }, () => {
  const result = run(['--version']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.toString('utf8').trim(), pkg.version);
});

test('the file is executable through its shebang on POSIX', { skip: skip || process.platform === 'win32' }, () => {
  const result = spawnSync(BIN, ['--only', 'email'], { input: LOG });
  assert.equal(result.status, 0, result.stderr && result.stderr.toString());
  assert.equal(result.stdout.toString('utf8'), 'user [EMAIL] from 203.0.113.42 phone 555-123-4567');
});
