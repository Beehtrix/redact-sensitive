'use strict';

// Node.js stream support for redact-sensitive.
//
// This lives in its own file, not in src/index.js, on purpose: it needs
// `node:stream`, and the main entry point has to keep loading in browsers
// and Deno without any Node built-ins. Use it as
// `require('redact-sensitive/src/stream')`.

const { Transform } = require('node:stream');
const { StringDecoder } = require('node:string_decoder');
const { redact, findSensitive } = require('./index.js');

// A single line longer than this is redacted in pieces instead of being
// buffered until its newline arrives. Generous: real log lines are far shorter.
const DEFAULT_MAX_LINE_LENGTH = 1024 * 1024;

// How much of an over-long line is kept back at each forced cut, so a secret
// that straddles the cut is still seen whole. Capped at half of maxLineLength.
const MAX_OVERLAP = 4096;

// A private key block (BEGIN ... END) spans many lines, so it is held back and
// redacted as one unit. Held text is capped; real keys are a few KiB.
const MAX_BLOCK_LENGTH = 64 * 1024;

// Keep these in step with the `privateKey` pattern in src/index.js.
const KEY_BEGIN = /-----BEGIN (?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/;
const KEY_END = /-----END (?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/;

// What the `privateKey` pattern swallows after a header with no END line:
// base64 body lines of 16+ characters. Also used to finish off a key whose
// block was released early at MAX_BLOCK_LENGTH.
const KEY_BODY_LINE = /^(?:[A-Za-z0-9+/]{16,}={0,2}|-----END (?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)\r?\n?$/;

function startsKeyBlock(line) {
  const begin = KEY_BEGIN.exec(line);
  return begin !== null && !KEY_END.test(line.slice(begin.index + begin[0].length));
}

function keyPatternEnabled(options) {
  if (options.only && !options.only.includes('privateKey')) return false;
  return !(options.except || []).includes('privateKey');
}

// Redacts one line and puts its original line ending (\n or \r\n) back.
function redactLine(line, options) {
  const eol = line.endsWith('\r\n') ? '\r\n' : line.endsWith('\n') ? '\n' : '';
  return redact(line.slice(0, line.length - eol.length), options) + eol;
}

// Picks where to cut an over-long line: `overlap` characters from the end,
// moved back to the start of any match that crosses that point so no secret
// is cut in half.
function safeCut(text, options, overlap) {
  let cut = text.length - overlap;
  const matches = findSensitive(text, options);
  let moved = true;
  while (moved) {
    moved = false;
    for (const match of matches) {
      if (match.index < cut && match.index + match.value.length > cut) {
        cut = match.index;
        moved = true;
      }
    }
  }
  if (cut <= 0) cut = text.length - overlap;
  const before = text.charCodeAt(cut - 1);
  if (before >= 0xd800 && before <= 0xdbff) cut -= 1;
  return cut;
}

class RedactTransform extends Transform {
  constructor(options, maxLineLength) {
    super();
    this.options = options;
    this.maxLineLength = maxLineLength;
    this.overlap = Math.min(MAX_OVERLAP, Math.floor(maxLineLength / 2));
    this.keysEnabled = keyPatternEnabled(options);
    this.decoder = new StringDecoder('utf8');
    // The incomplete last line seen so far.
    this.carry = '';
    // Lines of a private key block being held back, or null when not in one.
    this.block = null;
    // True after a key block was released early: its remaining body lines
    // (and END line) are dropped, as the privateKey pattern would drop them.
    this.finishingKey = false;
  }

  _transform(chunk, _encoding, callback) {
    let out;
    try {
      out = this._consume(this.decoder.write(chunk));
    } catch (error) {
      callback(error);
      return;
    }
    if (out) this.push(out);
    callback();
  }

  _flush(callback) {
    let out;
    try {
      out = this._consume(this.decoder.end());
      const last = this.carry;
      this.carry = '';
      if (last) out += this._line(last);
      if (this.block !== null) out += this._endBlock(false);
    } catch (error) {
      callback(error);
      return;
    }
    if (out) this.push(out);
    callback();
  }

  _consume(text) {
    let out = '';
    let start = 0;
    let newline = text.indexOf('\n');
    while (newline !== -1) {
      out += this._line(this.carry + text.slice(start, newline + 1));
      this.carry = '';
      start = newline + 1;
      newline = text.indexOf('\n', start);
    }
    this.carry += text.slice(start);
    if (this.carry.length > this.maxLineLength) out += this._splitLongLine();
    return out;
  }

  // `line` is a complete line including its line ending (the final line of
  // the stream may have none).
  _line(line) {
    if (this.block !== null) {
      this.block += line;
      if (KEY_END.test(line)) return this._endBlock(false);
      return this.block.length > MAX_BLOCK_LENGTH ? this._endBlock(true) : '';
    }
    if (this.finishingKey) {
      if (KEY_BODY_LINE.test(line)) {
        this.finishingKey = !KEY_END.test(line);
        return '';
      }
      this.finishingKey = false;
    }
    if (this.keysEnabled && startsKeyBlock(line)) {
      this.block = line;
      return this.block.length > MAX_BLOCK_LENGTH ? this._endBlock(true) : '';
    }
    return redactLine(line, this.options);
  }

  // Redacts and releases the held block. `releasedEarly` means it hit the
  // size cap before its END line, so the rest of the key is still to come.
  _endBlock(releasedEarly) {
    const text = this.block;
    this.block = null;
    this.finishingKey = releasedEarly;
    return redact(text, this.options);
  }

  _splitLongLine() {
    if (this.block !== null) {
      this.block += this.carry;
      this.carry = '';
      return this.block.length > MAX_BLOCK_LENGTH ? this._endBlock(true) : '';
    }
    const cut = safeCut(this.carry, this.options, this.overlap);
    const head = this.carry.slice(0, cut);
    this.carry = this.carry.slice(cut);
    return redact(head, this.options);
  }
}

/**
 * Returns a Transform stream that redacts sensitive data as text flows
 * through it. Accepts the same options as `redact()`, plus `maxLineLength`.
 * See the README ("Streams") for how lines, chunks and private key blocks
 * are handled.
 */
function redactStream(options = {}) {
  // Validates only/except/labels eagerly, so a typo throws here and not
  // halfway through a stream.
  redact('', options);
  const maxLineLength = options.maxLineLength === undefined ? DEFAULT_MAX_LINE_LENGTH : options.maxLineLength;
  if (!Number.isInteger(maxLineLength) || maxLineLength < 1) {
    throw new RangeError(`options.maxLineLength must be a positive integer, got ${String(maxLineLength)}`);
  }
  return new RedactTransform(options, maxLineLength);
}

module.exports = { redactStream };
