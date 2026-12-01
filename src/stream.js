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

// A line longer than this is truncated instead of being buffered until its
// newline arrives. Generous: real log lines are far shorter.
const DEFAULT_MAX_LINE_LENGTH = 1024 * 1024;

const TRUNCATED_MARKER = '[LINE_TRUNCATED]';

// When a line is truncated, this many characters before the cut are dropped
// as well, so a secret that is still arriving at the cut does not leave a
// fragment behind. Capped at half of maxLineLength.
const MAX_OVERLAP = 4096;

// A private key block (BEGIN ... END) spans many lines, so it is held back and
// redacted as one unit. Held text is capped; real keys are a few KiB.
const MAX_BLOCK_LENGTH = 64 * 1024;

// Keep these in step with the `privateKey` pattern in src/index.js.
const KEY_BEGIN = /-----BEGIN (?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/;
const KEY_END = /-----END (?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/;

// What counts as the rest of a private key once its block was released
// early: a base64 body line of 16+ characters, or the END line, optionally
// after a log prefix such as a timestamp.
const KEY_BODY_LINE = /(?:^|[\s:|>\]])(?:[A-Za-z0-9+/]{16,}={0,2}|-----END (?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)\r?\n?$/;

// Longer than any BEGIN header, to spot one split across dropped chunks.
const KEY_HEADER_TAIL = 48;

function startsKeyBlock(line) {
  const begin = KEY_BEGIN.exec(line);
  return begin !== null && !KEY_END.test(line.slice(begin.index + begin[0].length));
}

// findSensitive() loops forever on a custom pattern without the g flag, so
// hand it g-flagged RegExp objects. redact() itself is not affected.
function scanOptions(options) {
  if (!options.custom) return options;
  const custom = options.custom.map((entry) => {
    const regex = entry instanceof RegExp ? entry : new RegExp(entry.pattern, entry.flags || 'g');
    return regex.global ? regex : new RegExp(regex.source, regex.flags + 'g');
  });
  return { ...options, custom };
}

function keyPatternEnabled(options) {
  if (options.only && !options.only.includes('privateKey')) return false;
  return !(options.except || []).includes('privateKey');
}

// Picks where to truncate an over-long line: `overlap` characters before the
// end, moved back to the start of any match that crosses that point so no
// complete secret is cut in half.
function safeCut(text, scan, overlap) {
  let cut = text.length - overlap;
  const matches = findSensitive(text, scan);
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
  const before = text.charCodeAt(cut - 1);
  if (before >= 0xd800 && before <= 0xdbff) cut -= 1;
  return cut;
}

class RedactTransform extends Transform {
  constructor(options, maxLineLength) {
    super();
    this.options = options;
    this.scan = scanOptions(options);
    this.maxLineLength = maxLineLength;
    this.overlap = Math.min(MAX_OVERLAP, Math.floor(maxLineLength / 2));
    this.keysEnabled = keyPatternEnabled(options);
    this.decoder = new StringDecoder('utf8');
    // The incomplete last line seen so far.
    this.carry = '';
    // True while the rest of a truncated line is being dropped.
    this.discarding = false;
    this.droppedEndsWithCR = false;
    // The last few dropped characters, to spot a key header split across chunks.
    this.droppedTail = '';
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
    while (start < text.length) {
      const newline = text.indexOf('\n', start);
      if (this.discarding) {
        this._scanDropped(text.slice(start, newline === -1 ? text.length : newline));
        if (newline === -1) {
          this.droppedEndsWithCR = text.endsWith('\r');
          return out;
        }
        const previous = newline > start ? text[newline - 1] : this.droppedEndsWithCR ? '\r' : '';
        out += previous === '\r' ? '\r\n' : '\n';
        this.discarding = false;
        start = newline + 1;
      } else if (newline === -1) {
        break;
      } else {
        out += this._line(this.carry + text.slice(start, newline + 1));
        this.carry = '';
        start = newline + 1;
      }
    }
    this.carry += text.slice(start);
    if (this.carry.length > this.maxLineLength) out += this._splitLongLine();
    return out;
  }

  // A key header can sit in the part of a long line that is dropped. The
  // key's body lines follow on the next lines, so protect them.
  _scanDropped(piece) {
    const seen = this.droppedTail + piece;
    if (this.keysEnabled && startsKeyBlock(seen)) this.finishingKey = true;
    this.droppedTail = seen.slice(-KEY_HEADER_TAIL);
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
    return this._plainLine(line);
  }

  _plainLine(line) {
    const eol = line.endsWith('\r\n') ? '\r\n' : line.endsWith('\n') ? '\n' : '';
    const body = line.slice(0, line.length - eol.length);
    if (body.length > this.maxLineLength) return this._truncate(body) + eol;
    return redact(body, this.options) + eol;
  }

  // Redacts the start of an over-long line and replaces the rest with a
  // marker. A secret can be longer than any buffer (`password=` followed by
  // megabytes of base64), and once cut its tail no longer looks like a
  // secret, so the rest of the line is dropped rather than passed on.
  _truncate(text) {
    const prefix = text.slice(0, this.maxLineLength);
    const cut = safeCut(prefix, this.scan, this.overlap);
    return redact(prefix.slice(0, cut), this.options) + TRUNCATED_MARKER;
  }

  // Redacts and releases the held block. `releasedEarly` means it hit the
  // size cap before its END line, so the rest of the key is still to come.
  _endBlock(releasedEarly) {
    const text = this.block;
    this.block = null;
    this.finishingKey = releasedEarly;
    if (!releasedEarly) return redact(text, this.options);
    // No END line yet, so the rest of the held key is still unknown. Like the
    // privateKey pattern on a block with no END, drop the body lines that
    // follow the header, with or without a log prefix.
    const lines = text.match(/[^\n]*\n|[^\n]+$/g);
    let next = 1;
    while (next < lines.length && KEY_BODY_LINE.test(lines[next])) next += 1;
    return this._plainLine(lines[0]) + redact(lines.slice(next).join(''), this.options);
  }

  // The incomplete line is already over the limit, so it is truncated now
  // and the rest of it is dropped as it arrives.
  _splitLongLine() {
    if (this.block === null && this.keysEnabled && startsKeyBlock(this.carry)) this.block = '';
    if (this.block !== null) {
      this.block += this.carry;
      this.carry = '';
      if (this.block.length <= MAX_BLOCK_LENGTH) return '';
      this.discarding = true;
      this.droppedTail = '';
      return this._endBlock(true);
    }
    const out = this._truncate(this.carry);
    this.carry = '';
    this.discarding = true;
    this.droppedTail = '';
    return out;
  }
}

/**
 * Returns a Transform stream that redacts sensitive data as text flows
 * through it. Accepts the same options as `redact()`, plus `maxLineLength`
 * (lines longer than that are truncated). See the README ("Streams") for how
 * lines, chunks and private key blocks are handled.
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
