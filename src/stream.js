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
// newline arrives. Generous: real log lines are far shorter. Kept modest
// because the privateKey pattern in src/index.js is quadratic on a line of
// repeated BEGIN markers, so the line limit also limits that cost.
const DEFAULT_MAX_LINE_LENGTH = 64 * 1024;

const TRUNCATED_MARKER = '[LINE_TRUNCATED]';

// When a line is truncated, this many characters before the cut are dropped
// as well, so a secret that is still arriving at the cut does not leave a
// fragment behind. Capped at half of maxLineLength.
const MAX_OVERLAP = 4096;

// A private key block (BEGIN ... END) spans many lines, so it is held back and
// redacted as one unit. Held text is capped; real keys are a few KiB. A block
// that reaches the cap without an END line is redacted as it stands.
const MAX_BLOCK_LENGTH = 256 * 1024;

// Keep in step with the `privateKey` pattern in src/index.js.
const KEY_KIND = '(?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY';
const KEY_MARKER = new RegExp(`-----(BEGIN|END) ${KEY_KIND}-----`, 'g');

// Stands in for a BEGIN line that was in the dropped part of a long line, so
// the held key lines are still redacted as a key block.
const SYNTHETIC_KEY_HEADER = '-----BEGIN PRIVATE KEY-----\n';

// Longer than any BEGIN/END marker, to spot one split across dropped chunks.
const KEY_MARKER_TAIL = 48;

// 'BEGIN' when the last key marker in `text` opens a block (so the block is
// still open at the end of it), 'END' when it closes one, null when there is
// no marker.
function lastKeyMarker(text) {
  if (!text.includes('PRIVATE KEY-----')) return null;
  let last = null;
  for (const marker of text.matchAll(KEY_MARKER)) last = marker[1];
  return last;
}

function keyPatternEnabled(options) {
  if (options.only && !options.only.includes('privateKey')) return false;
  return !(options.except || []).includes('privateKey');
}

// findSensitive() loops forever on a custom pattern without the g flag, so
// hand it g-flagged RegExp objects. redact() itself is not affected.
function scanOptions(options) {
  if (!options.custom) return options;
  const custom = options.custom.map((entry) => {
    const regex = entry instanceof RegExp ? entry : new RegExp(entry.pattern, entry.flags || 'g');
    return regex.global ? regex : new RegExp(regex.source, `${regex.flags}g`);
  });
  return { ...options, custom };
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
  // Do not cut between the two halves of a surrogate pair.
  if (text.codePointAt(cut - 1) > 0xffff) cut -= 1;
  return cut;
}

function lineEnding(line) {
  if (line.endsWith('\r\n')) return '\r\n';
  return line.endsWith('\n') ? '\n' : '';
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
    // Lines of a private key block being held back, or null when not in one.
    this.block = null;
    // Where the last still-open BEGIN line starts inside `block`.
    this.keyStart = 0;
    // Set while the rest of a truncated line is being dropped.
    this.discard = null;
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
      if (this.block !== null) out += this._endBlock();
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
    if (this.discard) {
      const newline = text.indexOf('\n');
      this._drop(newline === -1 ? text : text.slice(0, newline));
      if (newline === -1) return out;
      out += this._endDiscard();
      start = newline + 1;
    }
    let newline = text.indexOf('\n', start);
    while (newline !== -1) {
      out += this._line(this.carry + text.slice(start, newline + 1));
      this.carry = '';
      start = newline + 1;
      newline = text.indexOf('\n', start);
    }
    this.carry += text.slice(start);
    return out + this._checkOverflow();
  }

  // A pending \r belongs to the line ending, so it does not count.
  _checkOverflow() {
    const { length } = this.carry;
    if (length <= this.maxLineLength) return '';
    if (length === this.maxLineLength + 1 && this.carry.endsWith('\r')) return '';
    return this._splitLongLine();
  }

  // `line` is a complete line including its line ending (the final line of
  // the stream may have none).
  _line(line) {
    const marker = this.keysEnabled ? lastKeyMarker(line) : null;
    if (this.block === null && marker === 'BEGIN') this.block = '';
    if (this.block !== null) {
      this._hold(line, marker);
      return marker === 'END' ? this._endBlock() : this._capBlock();
    }
    const eol = lineEnding(line);
    const body = line.slice(0, line.length - eol.length);
    if (body.length > this.maxLineLength) return this._truncate(body) + eol;
    return redact(body, this.options) + eol;
  }

  _hold(text, marker) {
    if (marker === 'BEGIN') this.keyStart = this.block.length;
    this.block += text;
  }

  // At the size cap, release what came before the last open BEGIN and keep
  // holding from there, so padding after a stray BEGIN cannot push a real key
  // across the cap. A single key longer than the cap is released as it stands.
  _capBlock() {
    if (this.block.length <= MAX_BLOCK_LENGTH) return '';
    if (this.keyStart === 0) return this._endBlock();
    const released = this.block.slice(0, this.keyStart);
    this.block = this.block.slice(this.keyStart);
    this.keyStart = 0;
    return redact(released, this.options);
  }

  _endBlock() {
    const text = this.block;
    this.block = null;
    this.keyStart = 0;
    return redact(text, this.options);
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

  // The incomplete line is already over the limit. If it opens a private key
  // block, hold it with the block. Otherwise truncate it now and drop the
  // rest of it as it arrives.
  _splitLongLine() {
    const marker = this.keysEnabled ? lastKeyMarker(this.carry) : null;
    if (this.block === null && marker === 'BEGIN') this.block = '';
    if (this.block !== null) {
      this._hold(this.carry, marker);
      this.carry = '';
      return this._capBlock();
    }
    const out = this._truncate(this.carry);
    this.discard = {
      endsWithCR: this.carry.endsWith('\r'),
      tail: this.carry.slice(-KEY_MARKER_TAIL),
      keyOpen: false,
    };
    this.carry = '';
    return out;
  }

  // Drops part of a truncated line. A key header can sit in the dropped
  // part, with the key's body on the lines that follow, so track whether a
  // BEGIN marker is still open without its END.
  _drop(piece) {
    if (piece.length === 0) return;
    const state = this.discard;
    state.endsWithCR = piece.endsWith('\r');
    if (!this.keysEnabled) return;
    const seen = state.tail + piece;
    for (const marker of seen.matchAll(KEY_MARKER)) state.keyOpen = marker[1] === 'BEGIN';
    state.tail = seen.slice(-KEY_MARKER_TAIL);
  }

  // The truncated line ended: restore its line ending, and hold the lines
  // that follow if a key block was left open in the dropped part.
  _endDiscard() {
    const { endsWithCR, keyOpen } = this.discard;
    this.discard = null;
    if (keyOpen) {
      this.block = SYNTHETIC_KEY_HEADER;
      this.keyStart = 0;
    }
    return endsWithCR ? '\r\n' : '\n';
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
