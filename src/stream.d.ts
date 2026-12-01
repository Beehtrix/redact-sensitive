import type { Transform } from 'node:stream';
import type { RedactOptions } from './index.js';

export interface RedactStreamOptions extends RedactOptions {
  /**
   * Longest line (in characters) that is buffered while waiting for its
   * newline. A longer line is redacted in pieces, cut so that no secret is
   * split. Default 1048576 (1 MiB). Must be a positive integer.
   */
  maxLineLength?: number;
}

/**
 * A Transform stream that redacts sensitive data line by line as text flows
 * through it. Accepts the same options as `redact()`. Throws a RangeError
 * for unknown `only` / `except` / `labels` names, like `redact()`.
 */
export function redactStream(options?: RedactStreamOptions): Transform;
