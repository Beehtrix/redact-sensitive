# Changelog

All notable changes to redact-sensitive are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]
- Landing page (`docs/index.html`): synced the API keys list with the README (added Airtable, Grafana, OpenRouter, Resend, Linear, Mapbox, Google Cloud, PyPI, npm and Bitbucket) and added IPv6 to the redacted-types table.
- Fixed Deno testing environment to support native type-checking. The Deno test command is now simply `deno test --allow-read --unstable-detect-cjs test/` without the `--no-check` flag.
  ([#82](https://github.com/sharkohark1234/redact-sensitive/issues/82)).

### Added

- `redactStream(options?)` in `redact-sensitive/src/stream`: a Node.js
  `Transform` stream that redacts text line by line as it flows through, with
  the same options as `redact()`. Secrets split across chunks, multi-byte UTF-8
  and `\r\n` line endings are handled, and private key blocks up to 64 KiB
  are redacted whole. The extra `maxLineLength` option (default 64 KiB) bounds
  memory: a longer line is truncated and marked `[LINE_TRUNCATED]`. It is a
  separate entry point so the main entry stays free of Node built-ins
  ([#5](https://github.com/sharkohark1234/redact-sensitive/issues/5)).
- Datadog API keys (32 hex characters) and application keys (40 hex
  characters) are now redacted as `[API_KEY]`, but only right after a
  Datadog key name, for example `DD_API_KEY=`, `DATADOG_APP_KEY=`,
  `datadog_api_key:`, `app_key:` or the `DD-API-KEY` / `DD-APPLICATION-KEY`
  headers; the key name stays readable and bare MD5 / SHA-1 hashes are
  left alone
  ([#98](https://github.com/sharkohark1234/redact-sensitive/issues/98)).
- PlanetScale service tokens (`pscale_tkn_` followed by 32–64 characters)
  are now redacted as `[TOKEN]`
  ([#105](https://github.com/sharkohark1234/redact-sensitive/issues/105)).
- OpenRouter API keys (`sk-or-v1-` followed by 64 lowercase hex characters)
  are now redacted as `[API_KEY]`
  ([#101](https://github.com/sharkohark1234/redact-sensitive/issues/101)).
- Grafana service account tokens (`glsa_<32 chars>_<8 hex chars>`) are now
  redacted as `[TOKEN]`
  ([#96](https://github.com/sharkohark1234/redact-sensitive/issues/96)).
- Airtable personal access tokens (`pat` followed by 14 alphanumeric
  characters) are now redacted as `[TOKEN]`
  ([#91](https://github.com/sharkohark1234/redact-sensitive/issues/91)).
- Heroku API tokens (`HRKU-` followed by 60 base64url characters) are now
  redacted as `[API_KEY]` (`[TOKEN]` when sent in an `Authorization: Bearer`
  header, which the existing header rule handles first); short lookalikes
  such as `HRKU-abc` and bare UUIDs are left alone
  ([#99](https://github.com/sharkohark1234/redact-sensitive/issues/99)).
- Discord bot tokens (`<24-28 chars>.<6 chars>.<27-34 chars>`) are now
  redacted as `[API_KEY]`; version numbers (`1.2.3`), file names
  (`archive.tar.gz`) and hostnames are left alone
  ([#41](https://github.com/sharkohark1234/redact-sensitive/issues/41)).
- Telegram bot tokens (`<bot-id>:<35-char secret>`) are now redacted as
  `[API_KEY]`; times (`12:30`) and ratios (`3:5`) are left alone
  ([#42](https://github.com/sharkohark1234/redact-sensitive/issues/42)).
- Bitbucket access tokens (`ATBB…`) are now redacted as `[API_KEY]`
  ([#48](https://github.com/sharkohark1234/redact-sensitive/issues/48)).
- Resend API keys (`re_…_…`) are now redacted as `[API_KEY]`
  ([#85](https://github.com/sharkohark1234/redact-sensitive/issues/85)).
- Google Cloud API keys (`AIza…`) are now redacted as `[API_KEY]`
  ([#19](https://github.com/sharkohark1234/redact-sensitive/issues/19)).
- Linear API keys (`lin_api_…`) are now redacted as `[API_KEY]`
  ([#53](https://github.com/sharkohark1234/redact-sensitive/issues/53)).
- Mapbox secret tokens (`sk.eyJ…`) are now redacted as `[API_KEY]`; public
  Mapbox tokens (`pk.eyJ…`) are left alone
  ([#51](https://github.com/sharkohark1234/redact-sensitive/issues/51)).
- PyPI API tokens (`pypi-…`) are now redacted as `[TOKEN]`
  ([#54](https://github.com/sharkohark1234/redact-sensitive/issues/54)).
- IPv6 addresses (`2001:db8::1`, `::1`, `::ffff:192.0.2.1`) are now redacted
  as `[IP]`
  ([#14](https://github.com/sharkohark1234/redact-sensitive/issues/14)).
- npm access tokens (`npm_…`) are now redacted as `[TOKEN]`
  ([#18](https://github.com/sharkohark1234/redact-sensitive/issues/18)).
- Notion API tokens (`ntn_…`, `secret_…`) are now redacted as `[TOKEN]`
  ([#78](https://github.com/sharkohark1234/redact-sensitive/issues/78)).
- Figma personal access tokens (`figd_…`) are now redacted as `[TOKEN]`
  ([#79](https://github.com/sharkohark1234/redact-sensitive/issues/79)).
- Shopify API access tokens and app client secrets (`shpat_…`, `shppa_…`,
  `shpca_…`, `shpss_…`) are now redacted as `[TOKEN]`
  ([#84](https://github.com/sharkohark1234/redact-sensitive/pull/84)).
- Runtime compatibility note (`docs/compatibility.md`): verified under Node
  (156 tests pass), Bun 1.4.4 (156 tests pass) and Deno 2.9.8 (last
  verified); re-checked 2026-11-27
  ([#58](https://github.com/sharkohark1234/redact-sensitive/issues/58)).
- Anthropic API keys (`sk-ant-api03-…`, `sk-ant-admin01-…`) are now redacted
  as `[API_KEY]`
  ([#74](https://github.com/sharkohark1234/redact-sensitive/issues/74)).
- SendGrid API keys (`SG.…`) are now redacted as `[API_KEY]`
  ([#43](https://github.com/sharkohark1234/redact-sensitive/issues/43)).
- Twilio API keys (`SK…`) are now redacted as `[API_KEY]`; Twilio Account
  SIDs (`AC…`) are left alone
  ([#45](https://github.com/sharkohark1234/redact-sensitive/issues/45)).
- Supabase access tokens (`sbp_`, `sbp_oauth_`, `sbp_v0_`) are now redacted
  as `[TOKEN]` ([#49](https://github.com/sharkohark1234/redact-sensitive/issues/49)).
- DigitalOcean personal access, OAuth access and refresh tokens (`dop_v1_`,
  `doo_v1_`, `dor_v1_`) are now redacted as `[TOKEN]`
  ([#46](https://github.com/sharkohark1234/redact-sensitive/issues/46)).
- GitLab access tokens using the default `glpat-` prefix are now redacted
  as `[TOKEN]` ([#47](https://github.com/sharkohark1234/redact-sensitive/issues/47)).
- Hugging Face user and organisation tokens (`hf_…`) are now redacted as
  `[TOKEN]`
  ([#50](https://github.com/sharkohark1234/redact-sensitive/issues/50)).
- Replicate API tokens (`r8_` followed by 37 alphanumeric characters) are
  now redacted as `[API_KEY]`; short lookalikes such as `r8_example` are
  left alone
  ([#104](https://github.com/sharkohark1234/redact-sensitive/issues/104)).
- New Relic user API keys (`NRAK-` followed by 27 lowercase letters and
  digits) are now redacted as `[API_KEY]`; other New Relic credentials are
  left alone
  ([#95](https://github.com/sharkohark1234/redact-sensitive/issues/95)).
- Benchmark script: `npm run bench` times `redact()` and
  `findSensitive()` over a 10,000-line synthetic log
  ([#57](https://github.com/sharkohark1234/redact-sensitive/issues/57)).
- The benchmark script now fails loudly when redaction breaks: it asserts
  the redacted output contains no `@example.com` or `4111 1111 1111 1111`
  and that `findSensitive()` found matches
  ([#67](https://github.com/sharkohark1234/redact-sensitive/issues/67)).
- Stripe secret keys (`sk_live_...`, `sk_test_...`) are now redacted as
  `[API_KEY]` ([#17](https://github.com/sharkohark1234/redact-sensitive/issues/17)).
- `aws_secret_access_key` and `secret_access_key` values are now redacted by
  the `key = value` pattern
  ([#20](https://github.com/sharkohark1234/redact-sensitive/issues/20)).
- `ENCRYPTED PRIVATE KEY` blocks and truncated PEM blocks with no `END` line
  are now redacted as `[PRIVATE_KEY]`
  ([#21](https://github.com/sharkohark1234/redact-sensitive/issues/21)).
- Passwords in database, cache and queue connection strings (`mongodb://`,
  `mongodb+srv://`, `postgres://`, `mysql://`, `redis://`, `amqp://`) are
  now redacted as `[PASSWORD]`, keeping the scheme, user and host readable.
  This covers the no-username form (`redis://:pass@host`) and passwords
  containing `@` or other special characters.
- Sentry DSNs are now redacted as `[DSN]` (only the public key; the ingest
  host and project id stay readable) instead of being mangled by the email
  pattern ([#55](https://github.com/sharkohark1234/redact-sensitive/issues/55)).
- GitHub fine-grained personal access tokens (`github_pat_...`) are now
  redacted as `[TOKEN]`
  ([#36](https://github.com/sharkohark1234/redact-sensitive/issues/36)).
- Slack incoming webhook URLs (`https://hooks.slack.com/services/...`,
  including GovSlack) are now redacted as `[WEBHOOK]`
  ([#52](https://github.com/sharkohark1234/redact-sensitive/issues/52)).
- Session cookie values in `Cookie` / `Set-Cookie` headers are now redacted
  as `[TOKEN]` for known session cookie names only
  ([#56](https://github.com/sharkohark1234/redact-sensitive/issues/56)).
- Mailchimp API keys (`<32 hex>-us<1-2 digits>`) are now redacted as
  `[API_KEY]`; a bare 32-character hex string is left untouched
  ([#44](https://github.com/sharkohark1234/redact-sensitive/issues/44)).
- CI now runs `npm test` on Node 16, 20 and 22 plus ESM (`.mjs`) and CJS
  (`.cjs`) smoke scripts, so a change breaking one loading style fails in
  CI instead of in a user's app
  ([#59](https://github.com/sharkohark1234/redact-sensitive/issues/59)).
- Added an interactive playground page (`docs/playground.html`) that
  redacts text live in the browser using the library source directly,
  with no build step and no network calls; the landing page now links
  to it ([#61](https://github.com/sharkohark1234/redact-sensitive/issues/61)).
- `redact-sensitive` command line tool (`bin/redact-sensitive.js`): redacts a
  file or stdin to stdout, with `--only` and `--except` taking the same
  pattern names as `redact()`. Node-only; the library entry point is
  unchanged
  ([#4](https://github.com/sharkohark1234/redact-sensitive/issues/4)).

### Fixed

- The phone pattern no longer redacts dashed serial numbers (for example
  `9876-5432-1098-7654`) as `[PHONE]`: a match can no longer start inside
  a digit-and-dash run, nor end in the middle of one (so a longer dashed
  number like `555-123-4567-8901` passes through whole), so serial, order
  and invoice numbers pass through unchanged
  ([#87](https://github.com/sharkohark1234/redact-sensitive/issues/87)).
- The TypeScript types test runs under Deno again: it moved from
  `test/types.test.ts` (CommonJS `require()`, which Deno cannot load from a
  `.ts` file) to `test/types.test.mts` with ESM imports, so `deno test
  --allow-read --unstable-detect-cjs test/` passes 153/153 (last verified
  2026-11-26) alongside `npm test` and `bun test`, which now pass 156/156;
  a Deno re-check at 156 is pending
  ([#82](https://github.com/sharkohark1234/redact-sensitive/issues/82)).
- Plain Deno import now works: `package.json` declares `"type": "commonjs"`,
  so Deno 2.9.8 detects the CommonJS module and
  `import { redact } from './src/index.js'` loads without the
  `--unstable-detect-cjs` flag
  ([#76](https://github.com/sharkohark1234/redact-sensitive/issues/76)).
- A host that merely contains "sentry" inside another label
  (`notsentry.example.com`) is no longer misclassified as a Sentry DSN:
  "sentry" must now be a whole dot-separated host label, so the key falls
  back to the email pattern instead
  ([#66](https://github.com/sharkohark1234/redact-sensitive/issues/66)).
- The API-key patterns now cover newer token formats: Stripe restricted keys
  (`rk_live_...`, `rk_test_...`), OpenAI service account keys (`sk-svcacct-...`),
  Slack `xoxe-...` tokens and AWS temporary session keys (`ASIA...`)
  ([#37](https://github.com/sharkohark1234/redact-sensitive/issues/37)).
- The email pattern no longer stalls on long digit-dash runs with no `@`
  (quadratic-time behaviour)
  ([#24](https://github.com/sharkohark1234/redact-sensitive/issues/24)).
- The `key = value` pattern now redacts base64 secret values in full: a
  `+` or `=` inside the value no longer leaves the tail unredacted
  ([#35](https://github.com/sharkohark1234/redact-sensitive/issues/35)).
- `redactObject` no longer drops symbol-keyed properties: enumerable
  symbol keys are carried over, and a value stored under a symbol whose
  description is a sensitive name (for example `Symbol('password')`) is
  redacted outright
  ([#23](https://github.com/sharkohark1234/redact-sensitive/issues/23)).

## [0.1.0]

### Added

- Initial release: redaction for emails, phone numbers, credit cards (Luhn),
  IBAN, GitHub/OpenAI/AWS/Slack API keys, JWTs, private-key blocks, SSNs,
  Indian PANs, IPv4 addresses, URL passwords, URL query-string secrets,
  `Authorization` headers, and `key = value` secrets.
- `redact()`, `redactObject()` and `findSensitive()`, with `only` / `except` /
  `labels` / `custom` options and TypeScript types.






