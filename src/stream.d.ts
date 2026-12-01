import type { Transform } from 'node:stream';
import type { RedactOptions } from './index.js';

export interface RedactStreamOptions extends RedactOptions {
  /**
   * Longest line (in characters, not counting the line ending) that is
   * redacted whole. A longer line is cut: its start is redacted, the rest is
   * dropped and replaced by `[LINE_TRUNCATED]`, and the line ending is kept.
   * This keeps memory bounded and never lets the tail of a very long secret
   * through. Default 1048576 (1 MiB). Must be a positive integer.
   */
  maxLineLength?: number;
}

/**
 * A Transform stream that redacts sensitive data line by line as text flows
 * through it. Accepts the same options as `redact()`. Throws a RangeError
 * for unknown `only` / `except` / `labels` names, like `redact()`.
 */
export function redactStream(options?: RedactStreamOptions): Transform;
