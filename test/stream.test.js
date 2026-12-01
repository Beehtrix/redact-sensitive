'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { Readable, Writable, pipeline } = require('node:stream');
const { pipeline: pipelinePromise } = require('node:stream/promises');
const { redact } = require('../src/index.js');
const { redactStream } = require('../src/stream.js');

const PEM = [
  '-----BEGIN RSA PRIVATE KEY-----',
  'MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun',
  'VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK',
  '-----END RSA PRIVATE KEY-----',
].join('\n');

// Runs `chunks` through redactStream() and resolves with the full output.
function run(chunks, options) {
  return new Promise((resolve, reject) => {
    const out = [];
    const stream = redactStream(options);
    stream.on('data', (piece) => out.push(Buffer.from(piece)));
    stream.on('error', reject);
    stream.on('end', () => resolve(Buffer.concat(out).toString('utf8')));
    for (const chunk of chunks) stream.write(chunk);
    stream.end();
  });
}

function splitEvery(buffer, size) {
  const chunks = [];
  for (let i = 0; i < buffer.length; i += size) chunks.push(buffer.subarray(i, i + size));
  return chunks;
}

test('redactStream redacts lines coming out of Readable.from', async () => {
  const source = Readable.from([
    'user ana@example.com logged in\n',
    'card 4111 1111 1111 1111 charged\n',
    'nothing to see here\n',
  ]);
  const out = [];
  for await (const piece of source.pipe(redactStream())) out.push(piece.toString());
  assert.equal(
    out.join(''),
    'user [EMAIL] logged in\ncard [CARD] charged\nnothing to see here\n'
  );
});

test('redactStream catches a secret split across chunk boundaries', async () => {
  const output = await run([
    'Contact ana@exa',
    'mple.com now\nsecond line card 4111 1111 11',
    '11 1111 end\ntoken = abcd',
    '1234efgh\n',
  ]);
  assert.equal(output, 'Contact [EMAIL] now\nsecond line card [CARD] end\ntoken = [API_KEY]\n');
});

test('redactStream output does not depend on how the input is chunked', async () => {
  const text = [
    'Contact ana@example.com or call 555-123-4567',
    'card 4111 1111 1111 1111, ip 203.0.113.42',
    'Authorization: Bearer abcdef123456',
    'plain line',
    '',
  ].join('\n');
  const expected = text.split('\n').map((line) => redact(line)).join('\n');
  for (let size = 1; size <= 17; size++) {
    const output = await run(splitEvery(Buffer.from(text), size));
    assert.equal(output, expected, `chunk size ${size}`);
  }
});

test('redactStream handles multi-byte UTF-8 characters split across chunks', async () => {
  const text = 'café ana@example.com ☃ 日本語 🔑 bob@example.com\nnaïve ✓ 555-123-4567\n';
  const expected = 'café [EMAIL] ☃ 日本語 🔑 [EMAIL]\nnaïve ✓ [PHONE]\n';
  const bytes = Buffer.from(text, 'utf8');
  for (let cut = 1; cut < bytes.length; cut++) {
    const output = await run([bytes.subarray(0, cut), bytes.subarray(cut)]);
    assert.equal(output, expected, `split at byte ${cut}`);
  }
  assert.equal(await run(splitEvery(bytes, 1)), expected);
});

test('redactStream redacts a final line that has no trailing newline', async () => {
  assert.equal(await run(['first a@b.com\nlast ana@example.com']), 'first [EMAIL]\nlast [EMAIL]');
  assert.equal(await run(['only ana@example.com']), 'only [EMAIL]');
});

test('redactStream emits nothing for empty input and keeps blank lines', async () => {
  assert.equal(await run([]), '');
  assert.equal(await run(['']), '');
  assert.equal(await run(['\n\na@b.com\n\n']), '\n\n[EMAIL]\n\n');
});

test('redactStream preserves \\n and \\r\\n line endings', async () => {
  assert.equal(
    await run(['a@b.com\r\nplain\nc@d.com\r\nlast e@f.com\r']),
    '[EMAIL]\r\nplain\n[EMAIL]\r\nlast [EMAIL]\r'
  );
});

test('redactStream handles \\r and \\n arriving in different chunks', async () => {
  assert.equal(await run(['a@b.com\r', '\nplain\r', '\n']), '[EMAIL]\r\nplain\r\n');
});

test('redactStream works inside pipeline() with a hand-chunked Readable', async () => {
  const source = new Readable({ read() {} });
  const received = [];
  const sink = new Writable({
    write(chunk, _encoding, callback) {
      received.push(chunk.toString('utf8'));
      callback();
    },
  });
  const done = pipelinePromise(source, redactStream(), sink);
  source.push('Signed up ana@exam');
  source.push('ple.com with api_key');
  source.push(' = abc123secret\n');
  source.push(null);
  await done;
  assert.equal(received.join(''), 'Signed up [EMAIL] with api_key = [API_KEY]\n');
});

test('redactStream works with the callback form of pipeline()', (t, done) => {
  const received = [];
  pipeline(
    Readable.from(['ip 203.0.113.42\n']),
    redactStream(),
    new Writable({
      write(chunk, _encoding, callback) {
        received.push(chunk.toString());
        callback();
      },
    }),
    (error) => {
      assert.ifError(error);
      assert.equal(received.join(''), 'ip [IP]\n');
      done();
    }
  );
});

test('redactStream accepts the same options as redact()', async () => {
  const text = 'a@b.com 555-123-4567 ip 203.0.113.42\n';
  const cases = [
    { only: ['email'] },
    { except: ['email'] },
    { keepLabels: false, replacement: '***' },
    { labels: { email: '[E-MAIL]', phone: '[TEL]' } },
    { custom: [{ pattern: 'ip \\d+', replacement: '[X]' }] },
  ];
  for (const options of cases) {
    const expected = redact(text.trimEnd(), options) + '\n';
    assert.equal(await run([text], options), expected, JSON.stringify(options));
  }
  assert.equal(await run([text], { only: ['email'] }), '[EMAIL] 555-123-4567 ip 203.0.113.42\n');
});

test('redactStream throws a RangeError for unknown option names, like redact()', () => {
  assert.throws(() => redactStream({ only: ['emial'] }), RangeError);
  assert.throws(() => redactStream({ except: ['nope'] }), RangeError);
  assert.throws(() => redactStream({ labels: { nope: 'x' } }), RangeError);
});

test('redactStream validates maxLineLength', () => {
  for (const bad of [0, -1, 1.5, NaN, '10']) {
    assert.throws(() => redactStream({ maxLineLength: bad }), RangeError, String(bad));
  }
});

test('redactStream redacts a multi-line private key block across chunks', async () => {
  const text = `before a@b.com\n${PEM}\nafter c@d.com\n`;
  const expected = 'before [EMAIL]\n[PRIVATE_KEY]\nafter [EMAIL]\n';
  assert.equal(redact(text), 'before [EMAIL]\n[PRIVATE_KEY]\nafter [EMAIL]\n');
  assert.equal(await run([text]), expected);
  for (const size of [1, 7, 33, 64]) {
    assert.equal(await run(splitEvery(Buffer.from(text), size)), expected, `chunk size ${size}`);
  }
});

test('redactStream redacts a private key block with CRLF line endings', async () => {
  const text = `x\r\n${PEM.replace(/\n/g, '\r\n')}\r\ny\r\n`;
  assert.equal(await run([text]), 'x\r\n[PRIVATE_KEY]\r\ny\r\n');
});

test('redactStream redacts a private key block whose lines carry a log prefix', async () => {
  const prefixed = PEM.split('\n').map((line) => `2026-01-01 INFO ${line}`).join('\n');
  const output = await run([`${prefixed}\ndone\n`]);
  assert.ok(!output.includes('MIIEowIBAAKC'), output);
  assert.ok(!output.includes('VTLw7onLRnrq0'), output);
  assert.ok(output.endsWith('\ndone\n'), output);
});

test('redactStream redacts a private key block that is cut off at the end of the stream', async () => {
  const truncated = PEM.split('\n').slice(0, 3).join('\n');
  const output = await run([`start\n${truncated}`]);
  assert.equal(output, redact(`start\n${truncated}`));
  assert.ok(!output.includes('MIIEowIBAAKC'), output);
  assert.ok(output.startsWith('start\n[PRIVATE_KEY]'), output);
});

test('redactStream redacts a private key block written on one line', async () => {
  const oneLine = 'key=-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0B\\n-----END PRIVATE KEY----- ok a@b.com\n';
  assert.equal(await run([oneLine]), redact(oneLine.trimEnd()) + '\n');
  assert.ok(!(await run([oneLine])).includes('MIIEvQ'));
});

test('redactStream does not hold back lines when the privateKey pattern is off', async () => {
  const text = `${PEM}\nz@z.com\n`;
  const out = [];
  const stream = redactStream({ only: ['email'] });
  stream.on('data', (piece) => out.push(piece.toString()));
  stream.write(text.slice(0, text.indexOf('-----END')));
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(out.join('').includes('MIIEowIBAAKC'), 'key lines should flow straight through');
  stream.end(text.slice(text.indexOf('-----END')));
  await new Promise((resolve) => stream.on('end', resolve));
  assert.equal(out.join(''), PEM + '\n[EMAIL]\n');
});

test('redactStream streams output instead of buffering the whole input', async () => {
  const stream = redactStream();
  const out = [];
  stream.on('data', (piece) => out.push(piece.toString()));
  for (let i = 0; i < 1000; i++) stream.write(`line ${i} a@b.com\n`);
  await new Promise((resolve) => setImmediate(resolve));
  const early = out.join('');
  assert.ok(early.startsWith('line 0 [EMAIL]\nline 1 [EMAIL]\n'), early.slice(0, 40));
  assert.ok(early.includes('line 999 [EMAIL]\n'), 'complete lines are emitted before end()');
  stream.end();
});

test('redactStream matches line-by-line redact() on random input split at random points', async () => {
  const pieces = ['ana@example.com', '4111 1111 1111 1111', '555-123-4567', 'plain', 'é☃', '203.0.113.42', 'token = abcd1234efgh', ' ', ' '];
  let seed = 12345;
  const random = (n) => {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
    return (seed >>> 16) % n;
  };
  let sawCrlf = false;
  for (let round = 0; round < 50; round++) {
    let text = '';
    for (let i = 0, count = 5 + random(60); i < count; i++) {
      text += pieces[random(pieces.length)] + (random(4) === 0 ? (random(2) ? '\r\n' : '\n') : ' ');
    }
    const expected = text
      .split(/(?<=\n)/)
      .map((line) => {
        const eol = line.endsWith('\r\n') ? '\r\n' : line.endsWith('\n') ? '\n' : '';
        return redact(line.slice(0, line.length - eol.length)) + eol;
      })
      .join('');
    const bytes = Buffer.from(text);
    const chunks = [];
    for (let at = 0; at < bytes.length; ) {
      const size = 1 + random(12);
      chunks.push(bytes.subarray(at, at + size));
      at += size;
    }
    assert.equal(await run(chunks), expected, `round ${round}`);
    sawCrlf = sawCrlf || text.includes('\r\n');
  }
  assert.ok(sawCrlf, 'the generated input covers \\r\\n line endings');
});

test('redactStream truncates a line longer than maxLineLength instead of buffering it', async () => {
  const options = { maxLineLength: 64 };
  const line = 'a@b.com ' + 'x'.repeat(500) + ' c@d.com';

  const stream = redactStream(options);
  const out = [];
  stream.on('data', (piece) => out.push(piece.toString()));
  for (const chunk of splitEvery(Buffer.from(line), 5)) stream.write(chunk);
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(out.join('').endsWith('[LINE_TRUNCATED]'), 'output is released before the line ends');
  stream.write('\nnext d@e.com\n');
  stream.end();
  await new Promise((resolve) => stream.on('end', resolve));
  const output = out.join('');
  assert.ok(output.endsWith('[LINE_TRUNCATED]\nnext [EMAIL]\n'), output);
  assert.ok(!output.includes('@') && !output.includes('xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'), output);
});

test('redactStream truncates the same way however the long line is chunked', async () => {
  const options = { maxLineLength: 64 };
  const text = 'start a@b.com ' + 'x'.repeat(300) + ' tail@example.com\r\nnext d@e.com\nlast ' + 'y'.repeat(200);
  const expected = await run([text], options);
  assert.ok(expected.startsWith('start [EMAIL] xxx'), expected);
  assert.ok(expected.includes('[LINE_TRUNCATED]\r\nnext [EMAIL]\n'), expected);
  assert.ok(expected.endsWith('[LINE_TRUNCATED]'), expected);
  assert.ok(!expected.includes('tail@'));
  for (const size of [1, 2, 7, 64, 65, 100, 1000]) {
    assert.equal(await run(splitEvery(Buffer.from(text), size), options), expected, `chunk size ${size}`);
  }
});

test('redactStream does not leak the tail of a very long secret value', async () => {
  const cases = [
    ['password=' + 'A'.repeat(5000), { maxLineLength: 256 }],
    ['https://example.com/?token=' + 'B'.repeat(5000), { maxLineLength: 256 }],
    ['api_key = ' + 'C'.repeat(300000), {}],
    ['x '.repeat(20) + 'secret=' + 'D'.repeat(2000), { maxLineLength: 64 }],
  ];
  for (const [secretLine, options] of cases) {
    for (const size of [1, 50, 100, 4096]) {
      const output = await run(splitEvery(Buffer.from(secretLine + '\nok\n'), size), options);
      assert.ok(!/([A-D])\1{15}/.test(output), `${secretLine.slice(0, 20)} chunk ${size}: ${output.slice(0, 120)}`);
      assert.ok(output.endsWith('\nok\n'), output.slice(-40));
    }
  }
});

test('redactStream never cuts a long line through a secret that is already visible', async () => {
  const filler = 'x'.repeat(30);
  const line = `${filler} ana@example.com ${filler} 4111 1111 1111 1111 ${filler} bob@example.com ${filler}\n`;
  for (let max = 40; max < 120; max += 3) {
    const output = await run(splitEvery(Buffer.from(line), 4), { maxLineLength: max });
    assert.ok(!/@|4111|1111/.test(output), `maxLineLength ${max}: ${output}`);
    assert.ok(output.endsWith('\n'), `maxLineLength ${max}: ${output}`);
    if (output.includes('[LINE_TRUNCATED]')) assert.ok(output.endsWith('[LINE_TRUNCATED]\n'));
  }
});

test('redactStream keeps a private key block together when it has an over-long line', async () => {
  const text = '-----BEGIN PRIVATE KEY-----\n' + 'A'.repeat(200000) + '\n' + 'B'.repeat(64) + '\n-----END PRIVATE KEY-----\nafter a@b.com\n';
  for (const [size, options] of [[1000, {}], [65536, {}], [300000, {}], [1000, { maxLineLength: 5000 }], [77, { maxLineLength: 70000 }]]) {
    const output = await run(splitEvery(Buffer.from(text), size), options);
    assert.ok(!/AAAAAAAA|BBBBBBBB/.test(output), `chunk ${size}: ${output.slice(0, 80)}`);
    assert.ok(output.endsWith('after [EMAIL]\n'), output.slice(-40));
  }
});

test('redactStream accepts string and Buffer chunks and a custom string encoding', async () => {
  const stream = redactStream();
  const out = [];
  stream.on('data', (piece) => out.push(piece.toString()));
  stream.write('a@b.com\n');
  stream.write(Buffer.from('c@d.com\n'));
  stream.write('6540662e636f6d0a', 'hex');
  stream.end();
  await new Promise((resolve) => stream.on('end', resolve));
  assert.equal(out.join(''), '[EMAIL]\n[EMAIL]\n[EMAIL]\n');
});

test('the main entry point does not load Node stream support', () => {
  const main = require('../src/index.js');
  assert.equal(main.redactStream, undefined);
  const source = require('node:fs').readFileSync(require.resolve('../src/index.js'), 'utf8');
  assert.ok(!/require\(\s*['"](?:node:)?stream/.test(source));
});

test('redactStream works per line: a match that needs a line break is not redacted', async () => {
  assert.equal(redact('token:\nabcdefgh12'), 'token:\n[API_KEY]');
  assert.equal(await run(['token:\nabcdefgh12\n']), 'token:\nabcdefgh12\n');
});

test('redactStream copes with custom patterns that have no g flag, even on long lines', async () => {
  const options = { only: [], maxLineLength: 8, custom: [{ pattern: 'secret', flags: 'i', replacement: '[S]' }] };
  const output = await run(['secret plain text\n', 'short\n'], options);
  assert.ok(output.endsWith('[LINE_TRUNCATED]\nshort\n'), output);
  const regexOptions = { only: [], maxLineLength: 8, custom: [/secret/i] };
  assert.ok((await run(['secret plain text\n'], regexOptions)).endsWith('[LINE_TRUNCATED]\n'));
});

test('redactStream still protects a private key whose BEGIN line is over-long and arrives in pieces', async () => {
  const text = `-----BEGIN PRIVATE KEY-----${' '.repeat(100)}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nZmFrZWtleWJvZHlmYWtla2V5Ym9keQ==\n-----END PRIVATE KEY-----\nafter a@b.com\n`;
  for (const size of [1, 10, 200, 100000]) {
    const output = await run(splitEvery(Buffer.from(text), size), { maxLineLength: 64 });
    assert.ok(!output.includes('MIIEvQ') && !output.includes('ZmFrZWtl'), `chunk ${size}: ${output}`);
    assert.ok(output.endsWith('after [EMAIL]\n'), output);
  }
});

test('redactStream protects a private key whose BEGIN line is only seen in the dropped part of a long line', async () => {
  const text = `${'x'.repeat(80)}-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\nafter a@b.com\n`;
  for (const size of [1, 7, 60, 100000]) {
    const output = await run(splitEvery(Buffer.from(text), size), { maxLineLength: 64 });
    assert.ok(!output.includes('MIIEvQ'), `chunk ${size}: ${output}`);
    assert.ok(output.endsWith('after [EMAIL]\n'), output);
  }
});

test('redactStream redacts a large private key block whole, up to the size cap', async () => {
  const body = 'A'.repeat(64) + '\n';
  const text = 'start\n-----BEGIN PRIVATE KEY-----\n' + body.repeat(800) + '-----END PRIVATE KEY-----\nafter a@b.com\n';
  for (const size of [1000, 65536, 1000000]) {
    assert.equal(await run(splitEvery(Buffer.from(text), size)), 'start\n[PRIVATE_KEY]\nafter [EMAIL]\n', `chunk ${size}`);
  }
});

test('redactStream releases an unterminated private key block at the size cap instead of growing', async () => {
  const stream = redactStream();
  const out = [];
  stream.on('data', (piece) => out.push(piece.toString()));
  stream.write('-----BEGIN PRIVATE KEY-----\n');
  const body = 'A'.repeat(64) + '\n';
  for (let i = 0; i < 5000; i++) stream.write(body);
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(out.join('').startsWith('[PRIVATE_KEY]\n'), 'held text is released at the size cap');
  stream.end();
});

test('redactStream does not count a pending \\r toward maxLineLength', async () => {
  const line = 'a'.repeat(64);
  const options = { maxLineLength: 64 };
  assert.equal(await run([line + '\r', '\n'], options), line + '\r\n');
  assert.equal(await run([line + '\r\n'], options), line + '\r\n');
  assert.equal(await run([line + 'b\r', '\nnext\n'], options), 'a'.repeat(32) + '[LINE_TRUNCATED]\r\nnext\n');
  assert.equal(await run([line + 'b', '\r', '\nnext\n'], options), 'a'.repeat(32) + '[LINE_TRUNCATED]\r\nnext\n');
});

test('redactStream sees a key header split at the point where a long line is truncated', async () => {
  const text = 'A'.repeat(250) + '-----BEGIN RSA PRIVATE ' + 'KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END RSA PRIVATE KEY-----\nafter a@b.com\n';
  const cut = 250 + '-----BEGIN RSA PRIVATE '.length;
  const bytes = Buffer.from(text);
  const output = await run([bytes.subarray(0, cut), bytes.subarray(cut)], { maxLineLength: 200 });
  assert.ok(!output.includes('MIIEvQ'), output);
  assert.ok(output.endsWith('after [EMAIL]\n'), output);
});

test('redactStream does not swallow later lines after a key that starts and ends in a dropped part', async () => {
  const options = { maxLineLength: 64 };
  const chunks = ['x'.repeat(65), '-----BEGIN PRIVATE KEY-----', ' junk ', '-----END PRIVATE KEY-----\n', 'INFO request abcdef0123456789\n'];
  assert.equal(await run(chunks, options), 'x'.repeat(32) + '[LINE_TRUNCATED]\nINFO request abcdef0123456789\n');
});

const REAL_KEY = [
  '-----BEGIN PRIVATE KEY-----',
  'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj',
  'MzMfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6lVMvDuictGeurT8jNbvJZHtCSuYEvu',
  '-----END PRIVATE KEY-----',
].join('\n');

test('redactStream still redacts a real key when attacker padding makes the size cap fire inside it', async () => {
  const filler = 'padding padding padding padding padding padding padding\n';
  const cap = 256 * 1024;
  for (let offset = -400; offset <= 20; offset += 7) {
    const pad = filler.repeat(Math.floor((cap + offset) / filler.length));
    const text = `-----BEGIN PRIVATE KEY-----\n${pad}${REAL_KEY}\nafter a@b.com\n`;
    const output = await run(splitEvery(Buffer.from(text), 40000));
    assert.ok(!output.includes('MIIEvQ') && !output.includes('MzMfYyji'), `offset ${offset}`);
    assert.ok(output.endsWith('after [EMAIL]\n'), `offset ${offset}`);
  }
});

test('redactStream keeps holding a key when an END marker and a new BEGIN share a line', async () => {
  const text = '-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY----- -----BEGIN PRIVATE KEY-----\n' +
    'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\nafter a@b.com\n';
  const output = await run([text]);
  assert.ok(!output.includes('MIIEvQ'), output);
  assert.ok(output.endsWith('after [EMAIL]\n'), output);
  assert.equal(output, redact(text.trimEnd()) + '\n');
});

test('redactStream truncates lines over 64 KiB by default', async () => {
  const output = await run(['a@b.com ' + 'x'.repeat(70000) + '\nnext c@d.com\n']);
  assert.ok(output.startsWith('[EMAIL] xxx'), output.slice(0, 20));
  assert.ok(output.endsWith('[LINE_TRUNCATED]\nnext [EMAIL]\n'), output.slice(-40));
  assert.ok(output.length < 70000);
});

test('redactStream still holds a key after a huge line that ends with the BEGIN marker', async () => {
  const text = 'x'.repeat(300000) + ' -----BEGIN PRIVATE KEY-----\n' + REAL_KEY.split('\n').slice(1).join('\n') + '\nafter a@b.com\n';
  for (const size of [3, 4096, 100000, 10000000]) {
    const output = await run(splitEvery(Buffer.from(text), size));
    assert.ok(!output.includes('MIIEvQ') && !output.includes('MzMfYyji'), `chunk ${size}`);
    assert.ok(output.endsWith('[PRIVATE_KEY]\nafter [EMAIL]\n'), `chunk ${size}: ${output.slice(-60)}`);
  }
});

test('redactStream holds a key whose BEGIN line is followed by a huge amount of text on the same line', async () => {
  const text = '-----BEGIN PRIVATE KEY-----' + 'y'.repeat(300000) + '\n' + REAL_KEY.split('\n').slice(1).join('\n') + '\nafter a@b.com\n';
  for (const size of [5000, 10000000]) {
    const output = await run(splitEvery(Buffer.from(text), size));
    assert.ok(!output.includes('MIIEvQ') && !output.includes('MzMfYyji'), `chunk ${size}`);
    assert.ok(output.endsWith('[PRIVATE_KEY]\nafter [EMAIL]\n'), `chunk ${size}: ${output.slice(-60)}`);
  }
});

test('redactStream takes bounded time on a single huge chunk of BEGIN markers', async () => {
  const marker = '-----BEGIN PRIVATE KEY-----';
  const started = Date.now();
  const output = await run([marker.repeat(30000) + '\nnext a@b.com\n', ('BEGIN ' + marker + '\n').repeat(8000)]);
  assert.ok(Date.now() - started < 8000, `took ${Date.now() - started} ms`);
  assert.ok(output.includes('[PRIVATE_KEY]'));
});

test('redactStream closes a held key when its END marker is in the dropped part of an over-long line', async () => {
  const text = '-----BEGIN PRIVATE KEY-----\n' + 'z'.repeat(70000) + '-----END PRIVATE KEY-----' + 'w'.repeat(5000) + '\nafter a@b.com\n';
  for (const size of [1000, 10000000]) {
    assert.equal(await run(splitEvery(Buffer.from(text), size)), '[PRIVATE_KEY]\nafter [EMAIL]\n', `chunk ${size}`);
  }
});

test('redactStream does not leak the start of a one-line key that is longer than maxLineLength', async () => {
  const key = '-----BEGIN PRIVATE KEY-----\\n' + 'MIIEvQIBADANBgkqhkiG9w0B'.repeat(70) + '\\n-----END PRIVATE KEY-----';
  const text = `key: ${key} tail a@b.com\n`;
  for (const size of [1, 50, 100000]) {
    const output = await run(splitEvery(Buffer.from(text), size), { maxLineLength: 200 });
    assert.ok(!output.includes('MIIEvQ'), `chunk ${size}: ${output}`);
    assert.ok(/^key: (\[PRIVATE_KEY\]|\[LINE_TRUNCATED\])\n$/.test(output), `chunk ${size}: ${output}`);
  }
});

test('redactStream adds no END marker of its own to a held block that ends with a long line', async () => {
  const text = '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----' + ' pad'.repeat(10000) + '\nafter a@b.com\n';
  for (const size of [1000, 1000000]) {
    const output = await run(splitEvery(Buffer.from(text), size));
    assert.ok(!output.includes('-----END'), `chunk ${size}: ${output.slice(0, 200)}`);
    assert.ok(output.includes('after [EMAIL]\n') || output.includes('after '), `chunk ${size}`);
  }
});

test('redactStream redacts a key that begins in the dropped part of a long line after an END', async () => {
  const text = '-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----' + 'x'.repeat(70000) +
    '-----BEGIN PRIVATE KEY-----\n' + 'MIIEvQIBADANBgkqhkiG9w0B\n'.repeat(5) + '-----END PRIVATE KEY-----\nok\n';
  for (const size of [1000, 2000000]) {
    const output = await run(splitEvery(Buffer.from(text), size));
    assert.ok(!output.includes('MIIEvQ'), `chunk ${size}: ${output.slice(0, 200)}`);
  }
});

test('redactStream redacts a key that begins in the dropped part of a long line inside a nearly full block', async () => {
  const body = `${'A'.repeat(59)}\n`;
  const text = '-----BEGIN PRIVATE KEY-----\n' + body.repeat(818) + 'x'.repeat(70000) +
    '-----BEGIN PRIVATE KEY-----\n' + 'MIIEvQIBADANBgkqhkiG9w0B\n'.repeat(5) + '-----END PRIVATE KEY-----\nok\n';
  for (const size of [1000, 2000000]) {
    const output = await run(splitEvery(Buffer.from(text), size));
    assert.ok(!output.includes('MIIEvQ'), `chunk ${size}: ${output.slice(0, 200)}`);
  }
});

test('redactStream adds no key label when a header kept from a long line is the only BEGIN', async () => {
  const text = '-----BEGIN PRIVATE KEY-----' + ' '.repeat(100) + '\n';
  for (const size of [1, 10, 1000]) {
    const output = await run(splitEvery(Buffer.from(text), size), { maxLineLength: 64 });
    assert.equal((output.match(/\[PRIVATE_KEY\]/g) ?? []).length, 1, `chunk ${size}: ${output}`);
  }
});

test('redactStream keeps the line break after an over-long line in a block, so the next line is still redacted', async () => {
  const text = '-----BEGIN PRIVATE KEY-----\n' + 'x'.repeat(70000) + '\napi_key = abcd1234secretvalue99\n';
  for (const size of [1000, 1000000]) {
    const output = await run(splitEvery(Buffer.from(text), size));
    assert.ok(!output.includes('abcd1234secretvalue99'), `chunk ${size}: ${output.slice(-120)}`);
  }
});
