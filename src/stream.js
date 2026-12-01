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
// that reaches the cap without an END line is redacted as it stands. Kept
// modest for the same reason as the line limit: the privateKey pattern is
// quadratic on repeated BEGIN markers.
const MAX_BLOCK_LENGTH = 64 * 1024;

// One line held in a block is cut to this, so a single huge line cannot use
// up the cap and leave no room for the key lines that follow it.
const MAX_BLOCK_LINE_LENGTH = MAX_BLOCK_LENGTH / 4;

// Keep in step with the `privateKey` pattern in src/index.js.
const KEY_KIND = '(?:ENCRYPTED |RSA |EC |OPENSSH |PGP )?PRIVATE KEY';
const KEY_MARKER = new RegExp(`-----(BEGIN|END) ${KEY_KIND}-----`, 'g');

// Stands in for a BEGIN line that was in the dropped part of a long line, so
// the held key lines are still redacted as a key block.
const SYNTHETIC_KEY_HEADER = '-----BEGIN PRIVATE KEY-----\n';

// Stands in for an END marker that was in text cut away from a held line, so
// the held block still closes and is redacted whole.
const SYNTHETIC_KEY_END = '-----END PRIVATE KEY-----';

// Longer than any BEGIN/END marker, to spot one split across dropped chunks.
const KEY_MARKER_TAIL = 48;

// The last key marker in `text` as { kind: 'BEGIN' | 'END', index }, or null.
// A BEGIN means a block is still open at the end of `text`, an END that it
// is closed.
function lastKeyMarker(text) {
  if (!text.includes('PRIVATE KEY-----')) return null;
  let last = null;
  for (const marker of text.matchAll(KEY_MARKER)) last = { kind: marker[1], index: marker.index };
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
    if (this.block === null && marker?.kind === 'BEGIN') return this._openBlock(line, marker) + this._capBlock();
    if (this.block !== null) {
      this._hold(line, marker);
      return marker?.kind === 'END' ? this._endBlock() : this._capBlock();
    }
    const eol = lineEnding(line);
    const body = line.slice(0, line.length - eol.length);
    if (body.length > this.maxLineLength) return this._truncate(body) + eol;
    return redact(body, this.options) + eol;
  }

  // A block starts at its BEGIN marker. What comes before the marker on the
  // same line is ordinary text, so it is redacted and written out now.
  _openBlock(text, marker) {
    const before = text.slice(0, marker.index);
    let out = '';
    if (before) out = before.length > this.maxLineLength ? this._truncate(before) : redact(before, this.options);
    this.block = '';
    this._hold(text.slice(marker.index), { kind: 'BEGIN', index: 0 });
    return out;
  }

  // Holds text inside the block. Each piece is cut to MAX_BLOCK_LINE_LENGTH,
  // so one huge line cannot make the block, or the redact() call on it, huge.
  _hold(text, marker) {
    if (marker?.kind === 'BEGIN') {
      this._append(text.slice(0, marker.index), false);
      this.keyStart = this.block.length;
      this._append(text.slice(marker.index), false);
    } else {
      this._append(text, marker?.kind === 'END');
    }
  }

  // `closing` is true when the text ends a block: if it is cut, its END
  // marker may be in the cut part, so a stand-in END is added.
  _append(text, closing) {
    if (text.length <= MAX_BLOCK_LINE_LENGTH) {
      this.block += text;
      return;
    }
    const kept = text.slice(0, MAX_BLOCK_LINE_LENGTH);
    const end = closing && lastKeyMarker(kept)?.kind !== 'END' ? `\n${SYNTHETIC_KEY_END}` : '';
    this.block += kept + end + lineEnding(text);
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
    let cut = safeCut(prefix, this.scan, this.overlap);
    // A key whose BEGIN is in the prefix but whose END is not has its body in
    // the part being dropped, so none of it may stay.
    const open = this.keysEnabled ? lastKeyMarker(prefix) : null;
    if (open?.kind === 'BEGIN') cut = Math.min(cut, open.index);
    return redact(prefix.slice(0, cut), this.options) + TRUNCATED_MARKER;
  }

  // The incomplete line is already over the limit. Its start is handled now
  // (held with a key block, or redacted and truncated) and the rest of it is
  // dropped as it arrives.
  _splitLongLine() {
    const carry = this.carry;
    this.carry = '';
    const marker = this.keysEnabled ? lastKeyMarker(carry) : null;
    let out = '';
    if (this.block === null && marker?.kind === 'BEGIN') {
      out = this._openBlock(carry, marker);
    } else if (this.block !== null) {
      this._hold(carry, marker);
    } else {
      out = this._truncate(carry);
    }
    this.discard = {
      endsWithCR: carry.endsWith('\r'),
      tail: carry.slice(-KEY_MARKER_TAIL),
      inBlock: this.block !== null,
      lastKind: marker ? marker.kind : null,
      dropped: false,
    };
    return this.block === null ? out : out + this._capBlock();
  }

  // Drops part of a truncated line. A key marker can sit in the dropped
  // part, so keep track of the last one.
  _drop(piece) {
    if (piece.length === 0) return;
    const state = this.discard;
    state.endsWithCR = piece.endsWith('\r');
    if (!this.keysEnabled) return;
    const seen = state.tail + piece;
    for (const marker of seen.matchAll(KEY_MARKER)) {
      state.lastKind = marker[1];
      state.dropped = true;
    }
    state.tail = seen.slice(-KEY_MARKER_TAIL);
  }

  // The truncated line ended. Inside a key block, its dropped part was key
  // text: an END marker there closes the block. Outside one, restore the line
  // ending, and hold the lines that follow if a BEGIN was left open.
  _endDiscardInBlock(lastKind, sawDropped, eol) {
    if (lastKind === 'END') {
      if (lastKeyMarker(this.block)?.kind !== 'END') this.block += `\n${SYNTHETIC_KEY_END}`;
      return this._endBlock() + eol;
    }
    if (lastKind !== 'BEGIN' || !sawDropped) {
      this.block += eol;
      return '';
    }
    // A new key began in the dropped part. A block that already has its END
    // is complete; otherwise the new key continues it.
    let released = '';
    if (lastKeyMarker(this.block)?.kind === 'END') {
      released = this._endBlock() + eol;
      this.block = SYNTHETIC_KEY_HEADER;
      this.keyStart = 0;
    } else {
      this.block += eol + SYNTHETIC_KEY_HEADER;
      this.keyStart = this.block.length - SYNTHETIC_KEY_HEADER.length;
    }
    return released;
  }

  _endDiscard() {
    const { endsWithCR, inBlock, lastKind, dropped } = this.discard;
    this.discard = null;
    const eol = endsWithCR ? '\r\n' : '\n';
    if (inBlock && this.block !== null) return this._endDiscardInBlock(lastKind, dropped, eol);
    if (lastKind === 'BEGIN') {
      this.block = SYNTHETIC_KEY_HEADER;
      this.keyStart = 0;
    }
    return eol;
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
