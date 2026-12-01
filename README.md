# redact-sensitive

Redact emails, phone numbers, API keys, credit cards and other sensitive data from text and logs — before they leave your app.

Zero dependencies. Works in Node.js 16+ and in browsers via bundlers. TypeScript types included.

```js
const { redact } = require('redact-sensitive');

redact('Contact me at ana@example.com or 555-123-4567');
// 'Contact me at [EMAIL] or [PHONE]'

redact('Card 4111 1111 1111 1111, api_key = abc123secret');
// 'Card [CARD], api_key = [API_KEY]'
```

Try it in your browser — no install needed: the [interactive playground](https://sharkohark1234.github.io/redact-sensitive/playground.html).

## Why

Logs, error reports and support tickets routinely leak the very data they were meant to debug. One `console.log(user)` can put an email, a token or a card number into a log store, a crash report or a shared screenshot. `redact-sensitive` is a one-line safety net: run untrusted text through it before logging, storing or sending it anywhere.

## Install

```bash
npm install redact-sensitive
```

## Usage

### `redact(text, options?)`

```js
const { redact, redactObject, findSensitive } = require('redact-sensitive');

redact('Email ana@example.com, IP 203.0.113.42');
// 'Email [EMAIL], IP [IP]'

// Redact only emails
redact('a@b.com 555-123-4567', { only: ['email'] });
// '[EMAIL] 555-123-4567'

// Use one replacement for everything
redact('a@b.com', { keepLabels: false, replacement: '***' });
// '***'

// Override the label of one pattern type only
redact('a@b.com 555-123-4567', { labels: { email: '[E-MAIL]', phone: '[TEL]' } });
// '[E-MAIL] [TEL]'
// `keepLabels: false` still wins over per-type labels. Labels are keyed by
// pattern name (`email`, `phone`, `urlQuerySecret`, `authHeader`, ...).
// They also apply to values redacted because of their object key name,
// matched by the key name: redactObject({ password: 'x' }, { labels: { password: '[PWD]' } })

// Add your own pattern
redact('order #12345', {
  custom: [{ pattern: '#\\d+', replacement: '[ORDER]' }],
});
```

### `redactObject(value, options?)`

Recursively redacts strings inside objects and arrays. Useful for sanitising a whole log payload:

```js
redactObject({ user: { email: 'ana@example.com' }, tags: ['x@y.com'] });
// { user: { email: '[EMAIL]' }, tags: ['[EMAIL]'] }

// Arrays of log records are walked too, including nested arrays:
redactObject({ records: [
  { email: 'ana@example.com', token: '<token-1>' },
  { email: 'bob@example.com', token: '<token-2>' },
] });
// { records: [
//   { email: '[EMAIL]', token: '[TOKEN]' },
//   { email: '[EMAIL]', token: '[TOKEN]' },
// ] }

// Values stored under a sensitive key name are replaced outright,
// whatever their type — even when they look like plain text:
redactObject({ password: 'hunter2', apiKey: 'abc123secret', user: 'ana' });
// { password: '[PASSWORD]', apiKey: '[API_KEY]', user: 'ana' }

// Add your own sensitive key names with `sensitiveKeys`:
redactObject({ myPhrase: 'shh' }, { sensitiveKeys: ['myPhrase'] });
// { myPhrase: '[REDACTED]' }
```

`only` and `except` must contain names from the supported-pattern table below.
Unknown names throw a `RangeError` listing the valid names, even for empty or non-string input.
For example, `{ only: ['emial'] }` throws instead of silently leaving email addresses visible.
`labels` keys are validated too: pattern names and normalized sensitive key names such as `password` are accepted.
This validation applies to both `redact` and `redactObject`.

Date, RegExp and other non-plain objects pass through unchanged — only plain objects, arrays and strings are rebuilt.

### `findSensitive(text, options?)`

Returns what would be redacted, without changing the text. Results are sorted by position in the text, each with its start `index`:

```js
findSensitive('mail a@b.com, card 4111111111111111');
// [
//   { type: 'email', value: 'a@b.com', index: 5 },
//   { type: 'creditCard', value: '4111111111111111', index: 19 },
// ]

// Only look for one type, like redact():
findSensitive('mail a@b.com, card 4111111111111111', { only: ['email'] });
// [{ type: 'email', value: 'a@b.com', index: 5 }]
```

## Command line

Redact a log file without writing any code:

```bash
npx redact-sensitive app.log > app.redacted.log
```

Without a file (or with `-`), the CLI reads stdin, so it works in a pipeline:

```bash
kubectl logs my-pod | npx redact-sensitive
```

`--only` and `--except` take comma-separated pattern names, the same names
`redact()` accepts in `options.only` / `options.except` (see the table below):

```bash
npx redact-sensitive --only email,ipv4 app.log
npx redact-sensitive --except phone app.log
```

Run `npx redact-sensitive --help` for the usage text and the full list of names.

- **Output.** The redacted text goes to stdout and is otherwise the input
  unchanged: no trailing newline is added, and line endings and a leading BOM
  are kept.
- **Exit codes.** `0` on success. `1` if the file cannot be read or the input is
  not valid UTF-8. `2` for a usage error: an unknown option, an unknown pattern
  name (the message is the same `Unknown name "..."` text `redact()` throws), or
  more than one file. Errors go to stderr and nothing is written to stdout.
- **Input must be UTF-8.** Invalid bytes are refused rather than replaced.
- **Memory.** The whole input is read into memory and redacted in one go. It is
  not streamed, because some patterns span lines (private key blocks, `key =`
  followed by a value on the next line), so redacting line by line or chunk by
  chunk would miss secrets. Peak memory is roughly seven times the input size
  (about 1 GB for a 135 MB log), and input over V8's maximum string length
  (about 512 MB) fails with an error. Split very large logs first (for example
  with `split -C 100m`), at line boundaries that do not cut a multi-line secret.
- **Untrusted logs.** The `privateKey` pattern gets slow on text with very many
  `-----BEGIN ... PRIVATE KEY-----` lines and no matching `END` line (the cost
  grows with the square of the input: about 10 s for 1 MB of such lines). This
  is how `redact()` itself behaves, so the CLI inherits it. If you pipe logs
  that an attacker can write to, add `--except privateKey` or bound the input
  size first.
- **Node only.** The CLI lives in `bin/` and is not imported by the library, so
  `require('redact-sensitive')` still works in browsers and Deno unchanged. The
  CLI has no programmatic API, so there are no extra TypeScript types.

## Logging

Plug redact-sensitive into your logger so secrets never reach the log store.
`redact-sensitive` itself stays zero-dependency — Winston and Pino are only
needed in your app, not by this package.

### Winston

Add a format that redacts the message and any attached meta before the log
reaches a transport. Note the extra `()` — `format(fn)` returns a factory,
so call it to get the format instance:

```js
const { createLogger, format, transports } = require('winston');
const { redactObject } = require('redact-sensitive');

// Redact the message and any attached meta before the log reaches a transport:
const redactFormat = format((info) => redactObject(info))();

const logger = createLogger({
  format: format.combine(redactFormat, format.simple()),
  transports: [new transports.Console()],
});

logger.info('Signed up ana@example.com with api_key = abc123secret', {
  user: 'ana@example.com',
});
// info: Signed up [EMAIL] with api_key = [API_KEY] {"user":"[EMAIL]"}
```

### Pino

Use the `logMethod` hook to redact every argument before Pino serialises it:

```js
const pino = require('pino');
const { redact, redactObject } = require('redact-sensitive');

// Redact every argument before Pino serialises it:
const logger = pino({
  hooks: {
    logMethod(args, method) {
      const redacted = args.map((arg) =>
        typeof arg === 'string' ? redact(arg) : redactObject(arg)
      );
      return method.apply(this, redacted);
    },
  },
});

logger.info({ user: 'ana@example.com' }, 'Signed up with api_key = abc123secret');
// {"level":30,"time":...,"user":"[EMAIL]","msg":"Signed up with api_key = [API_KEY]"}
```

## Streams

`redactStream(options?)` returns a Node.js `Transform` stream that redacts text as it flows through, so a large log is never held in memory unredacted. It takes the same options as `redact()` (`only`, `except`, `labels`, `keepLabels`, `replacement`, `custom`) and throws the same `RangeError` for unknown names.

It is a separate entry point, so the main `redact-sensitive` import stays free of Node built-ins and keeps working in browsers and Deno:

```js
const { pipeline } = require('node:stream/promises');
const fs = require('node:fs');
const { redactStream } = require('redact-sensitive/src/stream');

async function redactLogFile() {
  await pipeline(
    fs.createReadStream('app.log'),
    redactStream({ only: ['email', 'creditCard'] }),
    fs.createWriteStream('app.redacted.log'),
  );
}
```

How it works:

- Input is split into lines and each line goes through `redact()`. Only the incomplete last line is kept between chunks, so a secret split across two chunks is still caught, and the output is the same however the input is chunked.
- Input is decoded as UTF-8, so a multi-byte character split across chunks is handled. Invalid bytes become `U+FFFD`.
- Line endings (`\n` and `\r\n`) are kept as they were. A final line with no newline is redacted and written when the stream ends.
- Output is `Buffer` chunks; call `.setEncoding('utf8')` on the stream to read strings.
- Private key blocks (`-----BEGIN ... PRIVATE KEY-----` to `-----END ... PRIVATE KEY-----`) span many lines, so they are the one thing held back: from the BEGIN marker to the END line, then redacted as a single `[PRIVATE_KEY]`. Text before the BEGIN marker on the same line is redacted and written out as usual. Nothing else is buffered across lines. Held text is capped at 64 KiB (real keys are a few KiB), and any one line inside a block is cut to 16 KiB. At the cap, everything before the last BEGIN that is still open is released and holding continues from there, so padding after a stray BEGIN cannot push a real key over the cap. If more than 64 KiB sits between one BEGIN and its END (a key that large, or padding inside a key), the held text is redacted as it stands, like `redact()` does for a truncated key, and the lines after it are not recognised as key. Dropping everything until an END was rejected on purpose: a single stray mention of a BEGIN line would then delete the rest of the stream.
- Memory is bounded. A line longer than `maxLineLength` (default 64 KiB, not counting the line ending) is truncated: only its first `maxLineLength` characters are kept (minus up to 4 KiB, so a secret that is still arriving at the cut leaves no fragment) and they are redacted. The rest of that line is dropped and replaced by `[LINE_TRUNCATED]`, and the line ending is kept. Dropping is deliberate: a secret can be longer than any buffer (`password=` followed by megabytes of base64), and once it is cut, the tail no longer looks like a secret. Where the cut falls does not depend on how the input is chunked. Set `maxLineLength` above your longest line and your longest `custom` match, because a secret longer than the limit cannot be matched.

Limits: because redaction is per line, a pattern that needs to match across a line break (for example a `custom` pattern containing `\n`, or `token:` with its value on the next line) will not match. Use `redact()` on the whole text if you need that.

## Browser (Vite / webpack)

The package is plain CommonJS with no Node-only dependencies, so Vite and webpack bundle it as-is and the named import works without any plugin or polyfill; the snippet assumes your page has an `<input id="message">` and a `<p id="preview">`:

```js
// main.js
import { redact } from 'redact-sensitive';

const input = document.querySelector('#message');
const preview = document.querySelector('#preview');

input.addEventListener('input', () => {
  preview.textContent = redact(input.value);
});
```

## TypeScript

Types ship with the package — no `@types/redact-sensitive` install needed.
Import the functions and the types straight from `redact-sensitive`:

```ts
import { redact, redactObject, findSensitive } from 'redact-sensitive';
import type { RedactOptions, SensitiveMatch } from 'redact-sensitive';

const options: RedactOptions = { only: ['email'] };

const safe: string = redact('Contact ana@example.com', options);
// 'Contact [EMAIL]'

const payload = redactObject({ user: 'ana@example.com', tags: ['x@y.com'] });
// { user: '[EMAIL]', tags: ['[EMAIL]'] }

const found: SensitiveMatch[] = findSensitive('mail a@b.com');
// [{ type: 'email', value: 'a@b.com', index: 5 }]
```

`redactObject` keeps the type of the value you pass in, so the redacted
object has the same shape as the original.

`redactStream` and its `RedactStreamOptions` type (`RedactOptions` plus `maxLineLength`) come from `redact-sensitive/src/stream`.

## What is redacted

| Type | Example |
| --- | --- |
| Email | `ana@example.com` → `[EMAIL]` |
| Sentry DSNs | `https://key@o1.ingest.sentry.io/42` → key only → `[DSN]` (host and project id stay readable) |
| Phone | `+1 555-123-4567`, `+91 98765 43210` → `[PHONE]` |
| Credit card | Luhn-validated, 13–19 digits → `[CARD]` |
| IBAN | Country length and checksum validated, `DE89 3704 0044 0532 0130 00` → `[IBAN]` |
| API keys | Airtable `pat` + 14 alphanumeric characters, Grafana service account `glsa_…`, PlanetScale service `pscale_tkn_…`, GitHub `ghp_…` / `github_pat_…`, PyPI `pypi-…`, npm `npm_…`, Hugging Face `hf_…`, Figma `figd_…`, OpenAI `sk-…` / `sk-proj-…` / `sk-svcacct-…`, OpenRouter `sk-or-v1-…`, Anthropic `sk-ant-api03-…` / `sk-ant-admin01-…`, Google `AIza…`, Stripe `sk_live_…` / `sk_test_…` / `rk_live_…` / `rk_test_…`, Resend `re_…_…`, Linear `lin_api_…`, Mapbox secret `sk.eyJ…` (public `pk.eyJ…` left alone), Bitbucket access `ATBB…`, AWS `AKIA…` / `ASIA…`, Mailchimp `<32 hex>-us14`, Slack `xoxb-…` / `xoxe-…`, SendGrid `SG.…`, Twilio `SK…`, Telegram bot `<id>:<secret>`, Discord bot `<id>.<ts>.<hmac>`, Shopify `shpat_…` → `[TOKEN]` / `[API_KEY]` |
| JWT | `eyJ…` → `[TOKEN]` |
| GitLab access tokens (`gitlabToken`) | `glpat-` + 20 or more base64url characters → `[TOKEN]` |
| DigitalOcean tokens (`digitalOceanToken`) | `dop_v1_`, `doo_v1_` or `dor_v1_` + 64 hex characters → `[TOKEN]` |
| Supabase access tokens (`supabaseToken`) | `sbp_`, `sbp_oauth_` or `sbp_v0_` + 40 lowercase hex characters → `[TOKEN]` |
| Replicate API tokens (`replicateApiToken`) | `r8_` + 37 alphanumeric characters → `[API_KEY]` |
| New Relic user API keys (`newRelicApiKey`) | `NRAK-` + 27 lowercase letters and digits → `[API_KEY]` |
| Datadog API keys (`datadogApiKey`) | 32 hex characters, only right after a Datadog API key name such as `DD_API_KEY`, `DATADOG_API_KEY`, `datadog_api_key` or the `DD-API-KEY` header (any case, `_` / `-` optional, `=` or `:`, optional quotes) → key name kept, value → `[API_KEY]`; bare MD5 hashes are left alone |
| Datadog application keys (`datadogAppKey`) | 40 hex characters, only right after a Datadog application key name such as `DD_APP_KEY`, `DD_APPLICATION_KEY`, `DATADOG_APP_KEY`, `DATADOG_APPLICATION_KEY`, the `DD-APPLICATION-KEY` header, or an unprefixed `app_key` / `application_key` (same matching rules) → key name kept, value → `[API_KEY]`; bare SHA-1 hashes and git commits are left alone |
| Figma personal access tokens (`figmaToken`) | `figd_` + 40 or more alphanumeric characters → `[TOKEN]` |
| Notion API tokens (`notionToken`) | `ntn_` or `secret_` + 40 or more alphanumeric characters → `[TOKEN]` |
| Heroku API tokens (`herokuApiKey`) | `HRKU-` + 60 base64url characters (`A-Z a-z 0-9 _ -`) → `[API_KEY]` (`[TOKEN]` inside a `Bearer` header); bare UUIDs and `HRKU-` + UUID are left alone; tokens glued to longer `[A-Za-z0-9_-]` runs are not matched |
| Slack incoming webhooks | `https://hooks.slack.com/services/…` (also `hooks.slack-gov.com`) → `[WEBHOOK]` |
| Private key blocks | `-----BEGIN PRIVATE KEY-----` (also `ENCRYPTED`, `RSA`, `EC`, … and truncated blocks with no `END` line) → `[PRIVATE_KEY]` |
| SSN | `123-45-6789` → `[SSN]` |
| Indian PAN | `ABCDE1234F` → `[PAN]` |
| IPv4 | `203.0.113.42` → `[IP]` |
| IPv6 | `2001:db8::1`, `::1`, `::ffff:192.0.2.1` → `[IP]` |
| URL passwords | `https://user:pass@host` → `https://user:[PASSWORD]@host` |
| Connection strings | `mongodb://user:pass@host`, `postgres://user:pass@host`, `redis://:pass@host` → password only → `[PASSWORD]` |
| URL query-string secrets | `?token=abc123&user=ana` → `?token=[TOKEN]&user=ana` |
| Authorization headers | `Authorization: Bearer abc` → `Authorization: Bearer [TOKEN]`; `Basic …` → `[CREDENTIALS]` |
| Session cookie values | `Cookie: session=<id>; theme=dark` → `Cookie: session=[TOKEN]; theme=dark`; `Set-Cookie: sid=<id>; HttpOnly; Path=/` → `Set-Cookie: sid=[TOKEN]; HttpOnly; Path=/` |
| `key = value` secrets | `api_key = abc123…`, `aws_secret_access_key = …` → `api_key = [API_KEY]` |

Secrets in a URL query string are redacted only when the parameter name is a known secret name (`token`, `access_token`, `refresh_token`, `id_token`, `api_key`, `secret`, `client_secret`, `auth`, `authorization`, `password`, `passwd`, `pwd`, `session`, `sessionid`, with `_`/`-`/camelCase variants). Other parameters are left alone, as are similar-looking names such as `mytoken`. The label follows the parameter: tokens → `[TOKEN]`, API keys → `[API_KEY]`, secrets → `[SECRET]`, passwords → `[PASSWORD]`.

`Authorization` and `Proxy-Authorization` headers are redacted only for the `Bearer` and `Basic` schemes — the header name and scheme stay readable, only the credential is replaced. Other schemes (`Negotiate`, `Digest`, …) are left alone: their tokens are session-bound challenge responses, not reusable static credentials.

Session cookie values are redacted only when the cookie name is a known session name (`session`, `sessionid`, `sessiontoken`, `sid`, `auth`, `token`, `access_token`, `refresh_token`, `id_token`, with `_`/`-`/camelCase variants) in `Cookie` and `Set-Cookie` headers. Cookie names, harmless cookies and `Set-Cookie` attributes (`HttpOnly`, `Path`, `Expires`, …) are left alone, as are similar-looking names such as `mysession`.

Credit cards are only redacted when they pass the Luhn check, so a random 16-digit order number is left alone. Phone numbers need at least 7 digits and an area code or country code, so bare dashed digit runs — order, invoice, ticket and batch numbers, year ranges and serial numbers — pass through unchanged, while real phone numbers are redacted. Indian PAN numbers are matched in their five-letter, four-digit, one-letter form.

## What this is not

This is a safety net, not a guarantee. No pattern list can catch every secret in every format, and redaction happens after the secret already exists in memory. Treat it as one layer: keep real secrets out of logs in the first place, rotate any secret that was ever logged, and never rely on redaction alone for compliance.

## Contributing

Contributions are welcome — especially new redaction patterns. See [CONTRIBUTING.md](CONTRIBUTING.md). Good first issues are labelled `good first issue`.

Run the benchmark with `npm run bench`.

## Contributors

redact-sensitive exists thanks to everyone who has contributed code, fixes and ideas — this wall grows on its own as new pull requests land:

<a href="https://github.com/sharkohark1234/redact-sensitive/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=sharkohark1234/redact-sensitive" alt="contributors" />
</a>

## License

MIT. See [LICENSE](LICENSE).



