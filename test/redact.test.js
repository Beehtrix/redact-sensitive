'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { redact, redactObject, findSensitive } = require('../src/index.js');

test('redacts an email address', () => {
  assert.equal(redact('Contact ana@example.com please'), 'Contact [EMAIL] please');
});

test('redacts a phone number', () => {
  assert.equal(redact('Call 555-123-4567'), 'Call [PHONE]');
});

test('redacts Airtable personal access tokens and keeps near misses', () => {
  assert.equal(redact('patAAAAAAAAAAAAAA'), '[TOKEN]');
  assert.equal(redact('token: patAAAAAAAAAAAAAA'), 'token: [TOKEN]');
  assert.equal(redact('AIRTABLE_TOKEN=patAAAAAAAAAAAAAA'), 'AIRTABLE_TOKEN=[TOKEN]');
  assert.equal(redact('pbtAAAAAAAAAAAAAA'), 'pbtAAAAAAAAAAAAAA');
  assert.equal(redact('patAAAAAAAAAAAA'), 'patAAAAAAAAAAAA');
  assert.equal(redact('patAAAAAAAAAAAAAAZ'), 'patAAAAAAAAAAAAAAZ');
  assert.equal(redact('patAAAAAAAAAAAAAA_'), 'patAAAAAAAAAAAAAA_');
});

test('redacts Grafana service account tokens and keeps near misses', () => {
  const token = 'glsa_' + 'A'.repeat(32) + '_' + 'a'.repeat(8);
  assert.equal(redact(token), '[TOKEN]');
  assert.equal(redact(`Grafana token ${token} leaked`), 'Grafana token [TOKEN] leaked');
  assert.equal(redact(`GRAFANA_SA_TOKEN=${token}`), 'GRAFANA_SA_TOKEN=[TOKEN]');

  assert.equal(redact(token, { except: ['grafanaServiceAccountToken'] }), token);
  assert.equal(redact(token, { only: ['grafanaServiceAccountToken'] }), '[TOKEN]');
  assert.equal(
    redact(token, { labels: { grafanaServiceAccountToken: '[GRAFANA]' } }),
    '[GRAFANA]',
  );

  for (const text of [
    'glsb_' + 'A'.repeat(32) + '_' + 'a'.repeat(8),
    'glc_' + 'A'.repeat(32) + '_' + 'a'.repeat(8),
    'eyJrIjoi' + 'A'.repeat(32),
    'glsa_' + 'A'.repeat(31) + '_' + 'a'.repeat(8),
    'glsa_' + 'A'.repeat(32) + '_' + 'a'.repeat(7),
    token + '0',
    token + '_',
    'glsa_' + 'A'.repeat(32) + '_' + 'g'.repeat(8),
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['grafanaServiceAccountToken'] }), []);
  }
});

test('redacts a valid credit card but keeps a random 16-digit number that fails Luhn', () => {
  assert.equal(redact('Card 4111 1111 1111 1111'), 'Card [CARD]');
  assert.equal(redact('Order 1234567890123456'), 'Order 1234567890123456');
});

test('redacts a valid IBAN but keeps an IBAN-shaped string that fails the checksum', () => {
  // Public example IBANs from ISO 13616 / bank documentation, not real accounts.
  assert.equal(redact('Pay to DE89 3704 0044 0532 0130 00 today'), 'Pay to [IBAN] today');
  assert.equal(redact('IBAN: GB82WEST12345698765432'), 'IBAN: [IBAN]');
  assert.equal(redact('Product code AB12 CDEF GHIJ KLMN'), 'Product code AB12 CDEF GHIJ KLMN');
});

test('IBAN match stops at the country length, so a following word is not pulled in', () => {
  assert.equal(redact('BE68 5390 0754 7034 CODE'), '[IBAN] CODE');
  assert.equal(redact('NO93 8601 1117 947 ok'), '[IBAN] ok');
});

test('IBAN with an unknown country code is not reported, even with a valid checksum', () => {
  // XX is not an IBAN country; check digits 46 make the mod-97 sum valid.
  assert.deepEqual(findSensitive('XX46370400440532013000'), []);
});

test('redacts GitHub, OpenAI and AWS-style keys', () => {
  assert.equal(redact('token ghp_abcdefghij1234567890'), 'token [TOKEN]');
  assert.equal(redact('key sk-abcdefghij1234567890abcd'), 'key [API_KEY]');
  assert.equal(redact('key AKIAIOSFODNN7EXAMPLE'), 'key [AWS_KEY]');
});

test('redacts Stripe secret keys but not publishable keys', () => {
  // Built at runtime so no key-shaped literal is committed (secret scanners flag those).
  const body = 'a'.repeat(24);
  assert.equal(redact(`key sk_live_${body}`), 'key [API_KEY]');
  assert.equal(redact(`key sk_test_${body}`), 'key [API_KEY]');
  assert.equal(redact(`key pk_live_${body}`), `key pk_live_${body}`);
  assert.equal(redact('key sk_live_short'), 'key sk_live_short');
});

test('redacts ENCRYPTED PRIVATE KEY blocks', () => {
  assert.equal(
    redact('-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBvTCCAUY=\n-----END ENCRYPTED PRIVATE KEY-----'),
    '[PRIVATE_KEY]'
  );
});

test('redacts a truncated private key block that has no END line', () => {
  assert.equal(
    redact('key dump:\n-----BEGIN PRIVATE KEY-----\nMIIBvTCCAUYgAwIBAgI='),
    'key dump:\n[PRIVATE_KEY]'
  );
  assert.equal(
    redact('-----BEGIN RSA PRIVATE KEY-----\nMIIBvTCCAUYgAwIBAgIMIIBvTCCAUYgAwIBAgI\nMIIBvTCCAUYgAwIBAgIMIIBvTCCAUYgAwIBAgI'),
    '[PRIVATE_KEY]'
  );
});

test('a truncated private key block does not swallow the text after it', () => {
  assert.equal(
    redact('-----BEGIN PRIVATE KEY-----\nMIIBvTCCAUYgAwIBAgI=\nnext log line'),
    '[PRIVATE_KEY]\nnext log line'
  );
});

test('two complete private key blocks are redacted separately', () => {
  assert.equal(
    redact('-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\nkeep\n-----BEGIN EC PRIVATE KEY-----\nBBBB\n-----END EC PRIVATE KEY-----'),
    '[PRIVATE_KEY]\nkeep\n[PRIVATE_KEY]'
  );

});

test('many private key BEGIN lines with no END redact in linear time', () => {
  const lines = 40000;
  const input = '-----BEGIN PRIVATE KEY-----\n'.repeat(lines);
  const start = process.hrtime.bigint();
  const out = redact(input);
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert.equal(out, '[PRIVATE_KEY]\n'.repeat(lines));
  assert.ok(ms < 1000, `redaction took ${ms.toFixed(0)} ms`);
});

test('an unterminated private key at the end of a long input is still redacted', () => {
  const noise = '-----BEGIN PRIVATE KEY-----\n'.repeat(5000);
  assert.equal(
    redact(noise + '-----BEGIN RSA PRIVATE KEY-----\nMIIBvTCCAUYgAwIBAgIMIIBvTCCAUYgAwIBAgI'),
    '[PRIVATE_KEY]\n'.repeat(5000) + '[PRIVATE_KEY]'
  );
});

test('a complete private key block after an unterminated one is still redacted whole', () => {
  assert.equal(
    redact('-----BEGIN PRIVATE KEY-----\nMIIBvTCCAUYgAwIBAgI=\n-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\ntail'),
    '[PRIVATE_KEY]\n[PRIVATE_KEY]\ntail'
  );
});

test('redacts a password inside a URL only, keeping the rest', () => {
  assert.equal(
    redact('https://user:hunter2@example.com/x'),
    'https://user:[PASSWORD]@example.com/x'
  );
});

test('redacts nested values in objects and arrays', () => {
  assert.deepEqual(redactObject({ user: { email: 'a@b.com' }, tags: ['x@y.com'] }), {
    user: { email: '[EMAIL]' },
    tags: ['[EMAIL]'],
  });
});

test('redacts an Indian PAN number', () => {
  assert.equal(redact('PAN ABCDE1234F on file'), 'PAN [PAN] on file');
});

test('keeps text that only looks like an Indian PAN number', () => {
  assert.equal(redact('code ABCDE1234'), 'code ABCDE1234');
  assert.equal(redact('ref ABCDE1234FG'), 'ref ABCDE1234FG');
  assert.equal(redact('pan abcde1234f'), 'pan abcde1234f');
});

test('findSensitive lists what was found', () => {
  const found = findSensitive('mail a@b.com, card 4111111111111111');
  assert.deepEqual(
    found.map((f) => f.type).sort(),
    ['creditCard', 'email']
  );
});

// --- Issue #25: findSensitive returns matches in text order and honours options ---

test('findSensitive returns matches in text order with their index', () => {
  const found = findSensitive('card 4111111111111111 then mail a@b.com then phone 555-123-4567');
  assert.deepEqual(found, [
    { type: 'creditCard', value: '4111111111111111', index: 5 },
    { type: 'email', value: 'a@b.com', index: 32 },
    { type: 'phone', value: '555-123-4567', index: 51 },
  ]);
});

test('findSensitive honours options.only', () => {
  const found = findSensitive('mail a@b.com, card 4111111111111111', { only: ['email'] });
  assert.deepEqual(found, [{ type: 'email', value: 'a@b.com', index: 5 }]);
});

test('findSensitive honours options.except', () => {
  const found = findSensitive('mail a@b.com, card 4111111111111111', { except: ['email'] });
  assert.deepEqual(found, [{ type: 'creditCard', value: '4111111111111111', index: 19 }]);
});

test('findSensitive reports custom patterns as type custom', () => {
  const found = findSensitive('order #12345 and a@b.com', { custom: [{ pattern: '#\\d+' }] });
  assert.deepEqual(found, [
    { type: 'custom', value: '#12345', index: 6 },
    { type: 'email', value: 'a@b.com', index: 17 },
  ]);
});

test('findSensitive rejects unknown names in only', () => {
  assert.throws(() => findSensitive('a@b.com', { only: ['emial'] }), RangeError);
});

test('options.only limits redaction to one type', () => {
  assert.equal(redact('a@b.com 555-123-4567', { only: ['email'] }), '[EMAIL] 555-123-4567');
});

test('custom patterns are applied', () => {
  assert.equal(
    redact('order #12345', { custom: [{ pattern: '#\\d+', replacement: '[ORDER]' }] }),
    'order [ORDER]'
  );
});

test('leaves plain text untouched', () => {
  assert.equal(redact('Hello, world. No secrets here.'), 'Hello, world. No secrets here.');
});

test('redacts values stored under sensitive key names', () => {
  assert.deepEqual(
    redactObject({ password: 'hunter2', apiKey: 'abc123secret', user: 'ana' }),
    { password: '[PASSWORD]', apiKey: '[API_KEY]', user: 'ana' }
  );
});

test('sensitive key matching is case-insensitive and ignores separators', () => {
  assert.deepEqual(
    redactObject({ PASSWORD: 'x', Api_Key: 'y', 'access-key': 'z' }),
    { PASSWORD: '[PASSWORD]', Api_Key: '[API_KEY]', 'access-key': '[API_KEY]' }
  );
});

test('redacts sensitive keys nested in objects', () => {
  assert.deepEqual(
    redactObject({ config: { credentials: { token: 'tok123', host: 'example.com' } } }),
    { config: { credentials: { token: '[TOKEN]', host: 'example.com' } } }
  );
});

test('redacts sensitive keys inside arrays of objects', () => {
  assert.deepEqual(
    redactObject({ users: [{ name: 'ana', password: 'hunter2' }, { name: 'bob' }] }),
    { users: [{ name: 'ana', password: '[PASSWORD]' }, { name: 'bob' }] }
  );
});

test('non-sensitive keys keep their values (pattern redaction still applies)', () => {
  assert.deepEqual(
    redactObject({ user: 'ana', note: 'mail a@b.com', count: 3 }),
    { user: 'ana', note: 'mail [EMAIL]', count: 3 }
  );
});

test('redacts non-string values under sensitive keys', () => {
  assert.deepEqual(
    redactObject({ password: 12345, token: true, secret: null, apiKey: 0 }),
    { password: '[PASSWORD]', token: '[TOKEN]', secret: '[SECRET]', apiKey: '[API_KEY]' }
  );
});

test('options.sensitiveKeys extends the default sensitive key list', () => {
  assert.deepEqual(
    redactObject({ mySecretPhrase: 'shh', user: 'ana' }, { sensitiveKeys: ['mySecretPhrase'] }),
    { mySecretPhrase: '[REDACTED]', user: 'ana' }
  );
});

test('preserves a Date value inside an object while redacting a sibling email', () => {
  const created = new Date('2026-11-17T09:00:00.000Z');
  const out = redactObject({ created, email: 'a@b.com' });
  assert.ok(out.created instanceof Date);
  assert.equal(out.created.getTime(), created.getTime());
  assert.equal(out.email, '[EMAIL]');
});

test('returns a top-level Date unchanged', () => {
  const date = new Date('2026-11-17T09:00:00.000Z');
  assert.equal(redactObject(date), date);
});

test('preserves a RegExp value inside an object', () => {
  const pattern = /foo\d+/gi;
  const out = redactObject({ pattern });
  assert.equal(out.pattern, pattern);
  assert.equal(out.pattern.source, 'foo\\d+');
});

test('plain-object redaction still works after the non-plain fix', () => {
  assert.deepEqual(
    redactObject({ user: { email: 'a@b.com' }, tags: ['x@y.com'], when: new Date('2026-01-01T00:00:00.000Z') }),
    {
      user: { email: '[EMAIL]' },
      tags: ['[EMAIL]'],
      when: new Date('2026-01-01T00:00:00.000Z'),
    }
  );
});

// --- Issue #13: secrets in URL query strings ---

test('redacts only the value of sensitive query params, keeping other params', () => {
  assert.equal(
    redact('GET https://example.com/callback?token=abc123&user=ana&page=2'),
    'GET https://example.com/callback?token=[TOKEN]&user=ana&page=2'
  );
  assert.equal(
    redact('https://example.com/x?access_token=zzz&auth=yyy&lang=en'),
    'https://example.com/x?access_token=[TOKEN]&auth=[TOKEN]&lang=en'
  );
});

test('query param labels follow the param name', () => {
  assert.equal(redact('?api_key=abcdef0123'), '?api_key=[API_KEY]');
  assert.equal(redact('?client_secret=s3cr3tvalue'), '?client_secret=[SECRET]');
  assert.equal(redact('?password=hunter2'), '?password=[PASSWORD]');
  assert.equal(redact('?refresh_token=tok123'), '?refresh_token=[TOKEN]');
  assert.equal(redact('?sessionid=abc123'), '?sessionid=[TOKEN]');
  assert.equal(redact('?apiKey=abcdef0123'), '?apiKey=[API_KEY]');
});

test('query secret redaction is case-insensitive and stops at a fragment', () => {
  assert.equal(redact('?TOKEN=abc123'), '?TOKEN=[TOKEN]');
  assert.equal(redact('?token=abc123#section'), '?token=[TOKEN]#section');
});

test('query secret redaction works inside longer log lines and object values', () => {
  assert.equal(
    redact('200 GET /cb?token=abc123 HTTP/1.1'),
    '200 GET /cb?token=[TOKEN] HTTP/1.1'
  );
  assert.deepEqual(
    redactObject({ url: 'https://example.com/cb?token=abc123&user=ana' }),
    { url: 'https://example.com/cb?token=[TOKEN]&user=ana' }
  );
});

test('query secret redaction respects only / except / keepLabels', () => {
  assert.equal(redact('?token=abc123', { only: ['email'] }), '?token=abc123');
  assert.equal(redact('?token=abc123', { except: ['urlQuerySecret'] }), '?token=abc123');
  assert.equal(redact('?token=abc123', { keepLabels: false, replacement: '***' }), '?token=***');
  assert.equal(redact('?token=abc123', { labels: { urlQuerySecret: '[Q]' } }), '?token=[Q]');
});

test('query secret false positives stay untouched', () => {
  assert.equal(redact('?user=ana&page=2'), '?user=ana&page=2');
  // The param name must match exactly: longer names are not secrets.
  assert.equal(redact('?mytoken=abc123'), '?mytoken=abc123');
  assert.equal(redact('?tokenized=abc123'), '?tokenized=abc123');
  // An empty value has nothing to leak.
  assert.equal(redact('?token='), '?token=');
  // 'token' as a bare word in prose is not a query param.
  assert.equal(redact('your token is abc123'), 'your token is abc123');
});

// --- Issue #6: per-type custom replacement labels ---

test('options.labels overrides one pattern label at a time', () => {
  assert.equal(
    redact('a@b.com 555-123-4567', { labels: { email: '[E-MAIL]', phone: '[TEL]' } }),
    '[E-MAIL] [TEL]'
  );
  // A label for one type leaves every other type on its default label.
  assert.equal(redact('a@b.com', { labels: { phone: '[TEL]' } }), '[EMAIL]');
  assert.equal(redact('Call 555-123-4567', { labels: { email: '[E-MAIL]' } }), 'Call [PHONE]');
});

test('keepLabels: false wins over per-type labels', () => {
  assert.equal(
    redact('a@b.com', { labels: { email: '[E-MAIL]' }, keepLabels: false, replacement: '***' }),
    '***'
  );
});

test('options.labels works through redactObject, including sensitive keys', () => {
  assert.deepEqual(
    redactObject({ note: 'mail a@b.com' }, { labels: { email: '[E-MAIL]' } }),
    { note: 'mail [E-MAIL]' }
  );
  assert.deepEqual(
    redactObject({ password: 'hunter2' }, { labels: { password: '[PWD]' } }),
    { password: '[PWD]' }
  );
});

test('options.labels applies to urlPassword and genericApiKey too', () => {
  assert.equal(
    redact('https://user:hunter2@example.com/x', { labels: { urlPassword: '[PW]' } }),
    'https://user:[PW]@example.com/x'
  );
  assert.equal(
    redact('https://user:hunter2@example.com/x', { keepLabels: false, replacement: '***' }),
    'https://user:***@example.com/x'
  );
  assert.equal(
    redact('api_key = abcdefgh12345678', { labels: { genericApiKey: '[KEY]' } }),
    'api_key = [KEY]'
  );
});

// The README and landing page show this exact example, so pin it: a short
// placeholder such as `sk-...` would not be redacted at all, but a
// `key = value` secret is.
test('README example: card and key = value secret redact as documented', () => {
  assert.equal(
    redact('Card 4111 1111 1111 1111, api_key = abc123secret'),
    'Card [CARD], api_key = [API_KEY]'
  );
});

// --- Authorization header values in log text ---

test('redacts Bearer and Basic credentials, keeping header name and scheme', () => {
  assert.equal(redact('Authorization: Bearer abc123opaque'), 'Authorization: Bearer [TOKEN]');
  assert.equal(redact('Authorization: Basic dXNlcjpwYXNz'), 'Authorization: Basic [CREDENTIALS]');
});

test('auth header redaction is case-insensitive and covers Proxy-Authorization', () => {
  assert.equal(redact('authorization: Bearer xyz'), 'authorization: Bearer [TOKEN]');
  assert.equal(redact('Proxy-Authorization: Basic dXNlcjpwYXNz'), 'Proxy-Authorization: Basic [CREDENTIALS]');
});

test('auth header redaction works inside longer log lines', () => {
  assert.equal(
    redact('request headers: Authorization: Bearer abc123, Content-Type: text/plain'),
    'request headers: Authorization: Bearer [TOKEN], Content-Type: text/plain'
  );
});

test('auth header redaction respects only / except / keepLabels', () => {
  assert.equal(redact('Authorization: Bearer abc', { only: ['email'] }), 'Authorization: Bearer abc');
  assert.equal(redact('Authorization: Bearer abc', { except: ['authHeader'] }), 'Authorization: Bearer abc');
  assert.equal(
    redact('Authorization: Bearer abc', { keepLabels: false, replacement: '***' }),
    'Authorization: Bearer ***'
  );
});

test('other auth schemes are left alone', () => {
  // Deliberate choice: only Bearer (reusable opaque token) and Basic
  // (base64 username:password) are redacted. Negotiate, Digest and friends
  // carry session-bound challenge responses, not static credentials, so
  // they are not treated as secrets here.
  assert.equal(redact('Authorization: Negotiate YIIabc123'), 'Authorization: Negotiate YIIabc123');
  assert.equal(redact('Authorization: Digest username="ana"'), 'Authorization: Digest username="ana"');
  // A scheme with no credential has nothing to leak.
  assert.equal(redact('Authorization: Bearer'), 'Authorization: Bearer');
});

// --- Issue #56: session cookie values in Cookie / Set-Cookie headers ---

test('redacts session cookie values, keeping harmless cookies', () => {
  assert.equal(
    redact('Cookie: session=abc123; theme=dark'),
    'Cookie: session=[TOKEN]; theme=dark'
  );
  assert.equal(
    redact('Cookie: theme=dark; sid=abc123; lang=en'),
    'Cookie: theme=dark; sid=[TOKEN]; lang=en'
  );
  assert.equal(
    redact('Cookie: token=abc123; prefs=compact'),
    'Cookie: token=[TOKEN]; prefs=compact'
  );
});

test('redacts Set-Cookie session values, keeping attributes readable', () => {
  assert.equal(
    redact('Set-Cookie: sid=abc123; HttpOnly; Path=/'),
    'Set-Cookie: sid=[TOKEN]; HttpOnly; Path=/'
  );
  assert.equal(
    redact('Set-Cookie: session=abc123; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; SameSite=Lax; Max-Age=3600'),
    'Set-Cookie: session=[TOKEN]; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; SameSite=Lax; Max-Age=3600'
  );
});

test('session cookie names match like query params: separators and case ignored', () => {
  assert.equal(redact('Cookie: session_id=abc123'), 'Cookie: session_id=[TOKEN]');
  assert.equal(redact('Cookie: session-id=abc123'), 'Cookie: session-id=[TOKEN]');
  assert.equal(redact('Cookie: sessionId=abc123'), 'Cookie: sessionId=[TOKEN]');
  assert.equal(redact('Cookie: SESSIONID=abc123'), 'Cookie: SESSIONID=[TOKEN]');
  assert.equal(redact('Cookie: SID=abc123'), 'Cookie: SID=[TOKEN]');
  assert.equal(redact('Cookie: auth=abc123'), 'Cookie: auth=[TOKEN]');
  assert.equal(redact('Cookie: access_token=abc123'), 'Cookie: access_token=[TOKEN]');
});

test('session cookie header names are case-insensitive', () => {
  assert.equal(redact('cookie: session=abc123'), 'cookie: session=[TOKEN]');
  assert.equal(redact('COOKIE: session=abc123'), 'COOKIE: session=[TOKEN]');
  assert.equal(redact('set-cookie: sid=abc123; HttpOnly'), 'set-cookie: sid=[TOKEN]; HttpOnly');
});

test('session cookie false positives stay untouched', () => {
  // The cookie name must match exactly: longer names are not sessions.
  assert.equal(redact('Cookie: mysession=abc123'), 'Cookie: mysession=abc123');
  assert.equal(redact('Cookie: sessionid2=abc123'), 'Cookie: sessionid2=abc123');
  assert.equal(redact('Cookie: tokenized=abc123'), 'Cookie: tokenized=abc123');
  assert.equal(redact('Cookie: authuser=ana'), 'Cookie: authuser=ana');
  // A session word outside a Cookie header is not a cookie.
  assert.equal(redact('your session is abc123'), 'your session is abc123');
  // An empty value has nothing to leak.
  assert.equal(redact('Cookie: session=; theme=dark'), 'Cookie: session=; theme=dark');
  // A cookie with no '=' at all is a flag, not a value.
  assert.equal(redact('Set-Cookie: theme=dark; HttpOnly'), 'Set-Cookie: theme=dark; HttpOnly');
});

test('session cookie redaction handles quoted values and longer log lines', () => {  assert.equal(
    redact('Cookie: session="abc123"; theme=dark'),
    'Cookie: session="[TOKEN]"; theme=dark'
  );
  assert.equal(
    redact('request headers: Cookie: session=abc123; theme=dark, Content-Type: text/plain'),
    'request headers: Cookie: session=[TOKEN]; theme=dark, Content-Type: text/plain'
  );
  assert.deepEqual(
    redactObject({ headers: 'Cookie: session=abc123; theme=dark' }),
    { headers: 'Cookie: session=[TOKEN]; theme=dark' }
  );
  // Two header lines in one log are both redacted.
  assert.equal(
    redact('Cookie: session=abc123\nSet-Cookie: sid=def456; HttpOnly'),
    'Cookie: session=[TOKEN]\nSet-Cookie: sid=[TOKEN]; HttpOnly'
  );
});

test('unquoted session cookie value does not swallow a closing quote', () => {
  // '"' is not a cookie-octet (RFC 6265), so an unquoted value ends at
  // the closing quote of surrounding log syntax (e.g. a JSON string)
  // and that syntax is kept untouched.
  assert.equal(
    redact('{"headers": "Cookie: session=abc123"}'),
    '{"headers": "Cookie: session=[TOKEN]"}'
  );
  assert.equal(
    redact('{"headers": "Set-Cookie: sid=abc123; HttpOnly"}'),
    '{"headers": "Set-Cookie: sid=[TOKEN]; HttpOnly"}'
  );
});

test('session cookie redaction respects only / except / keepLabels and is reported by findSensitive', () => {
  assert.equal(redact('Cookie: session=abc123', { only: ['email'] }), 'Cookie: session=abc123');
  assert.equal(redact('Cookie: session=abc123', { except: ['sessionCookie'] }), 'Cookie: session=abc123');
  assert.equal(
    redact('Cookie: session=abc123', { keepLabels: false, replacement: '***' }),
    'Cookie: session=***'
  );
  assert.equal(
    redact('Cookie: session=abc123', { labels: { sessionCookie: '[S]' } }),
    'Cookie: session=[S]'
  );
  const found = findSensitive('Cookie: session=abc123; theme=dark');
  assert.ok(found.some((f) => f.type === 'sessionCookie'));
});

test('findSensitive reports the new pattern types', () => {
  const found = findSensitive('?token=abc123 and Authorization: Bearer xyz');
  assert.deepEqual(
    found.map((f) => f.type).sort(),
    ['authHeader', 'urlQuerySecret']
  );
});

// Unknown option names must not silently disable or change redaction.
for (const option of ['only', 'except', 'labels']) {
  test(`rejects unknown names in ${option}`, () => {
    const options = { [option]: option === 'labels' ? { emial: '[MAIL]' } : ['emial'] };
    for (const input of ['a@example.com', '', null, 42]) {
      assert.throws(() => redact(input, options), (error) => {
        assert.ok(error instanceof RangeError);
        assert.match(error.message, new RegExp(option));
        assert.match(error.message, /emial/);
        assert.match(error.message, /email/);
        return true;
      });
    }
    for (const input of [{}, [], { password: 'synthetic' }]) {
      assert.throws(() => redactObject(input, options), RangeError);
    }
  });
}

test('accepts all current pattern names and sensitive-key labels', () => {
  const { PATTERNS, SENSITIVE_KEYS } = require('../src');
  const names = PATTERNS.map((pattern) => pattern.name);
  assert.equal(redact('a@example.com', { only: names }), '[EMAIL]');
  assert.equal(redact('a@example.com', { except: names }), 'a@example.com');
  assert.equal(redact('a@example.com', { only: [] }), 'a@example.com');
  const labels = Object.fromEntries([...names, ...SENSITIVE_KEYS.keys()].map((name) => [name, '[CUSTOM]']));
  assert.deepEqual(redactObject({ password: 'synthetic', note: 'a@example.com' }, { labels }), {
    password: '[CUSTOM]', note: '[CUSTOM]',
  });
});

test('sensitive key names are not accepted as pattern filters', () => {
  assert.throws(() => redact('text', { only: ['password'] }), RangeError);
  assert.throws(() => redact('text', { except: ['password'] }), RangeError);
});

test('every PATTERNS entry matches the exported TypeScript shape', () => {
  const { PATTERNS } = require('../src');
  assert.ok(Array.isArray(PATTERNS));
  assert.ok(PATTERNS.length > 0);
  for (const pattern of PATTERNS) {
    assert.equal(typeof pattern.name, 'string');
    assert.equal(typeof pattern.label, 'string');
    assert.ok(pattern.regex instanceof RegExp);
    if (pattern.replacement !== undefined) {
      assert.ok(typeof pattern.replacement === 'string' || typeof pattern.replacement === 'function');
    }
    if (pattern.labelFor !== undefined) assert.equal(typeof pattern.labelFor, 'function');
    if (pattern.validate !== undefined) assert.equal(typeof pattern.validate, 'function');
  }
  // Spot-check the specialised entries the type has to cover.
  const byName = Object.fromEntries(PATTERNS.map((p) => [p.name, p]));
  assert.equal(typeof byName.urlPassword.replacement, 'string');
  assert.equal(typeof byName.connectionString.replacement, 'function');
  assert.equal(typeof byName.genericApiKey.replacement, 'function');
  assert.equal(typeof byName.urlQuerySecret.labelFor, 'function');
  assert.equal(typeof byName.authHeader.labelFor, 'function');
  assert.equal(typeof byName.iban.validate, 'function');
});

// --- Issue #22: redactObject crashes on circular references and very deep nesting ---

test('redactObject replaces a self-reference with [Circular] instead of throwing', () => {
  const c = { name: 'ana' };
  c.self = c;
  assert.deepEqual(redactObject(c), { name: 'ana', self: '[Circular]' });
});

test('redactObject replaces a mutual two-object cycle with [Circular]', () => {
  const a = { name: 'ana' };
  const b = { name: 'bob', back: a };
  a.other = b;
  const out = redactObject(a);
  assert.equal(out.name, 'ana');
  assert.equal(out.other.name, 'bob');
  assert.equal(out.other.back, '[Circular]');
});

test('redactObject replaces a self-referencing array with [Circular]', () => {
  const arr = ['a@b.com'];
  arr.push(arr);
  assert.deepEqual(redactObject(arr), ['[EMAIL]', '[Circular]']);
});

test('redactObject does not mistake a shared non-circular object for a cycle', () => {
  const shared = { email: 'a@b.com' };
  assert.deepEqual(redactObject({ first: shared, second: shared }), {
    first: { email: '[EMAIL]' },
    second: { email: '[EMAIL]' },
  });
});

test('redactObject does not throw on a 5,000-deep object and caps it with a placeholder', () => {
  let deep = { leaf: 'a@b.com' };
  for (let i = 0; i < 5000; i++) deep = { next: deep };
  let out;
  assert.doesNotThrow(() => {
    out = redactObject(deep);
  });
  // Walk down until the depth cap: the value there is the placeholder.
  let cur = out;
  let steps = 0;
  while (typeof cur === 'object' && cur !== null) {
    cur = cur.next;
    steps++;
  }
  assert.equal(cur, '[DEPTH_LIMIT]');
  assert.ok(steps <= 101, `depth cap reached after ${steps} levels`);
});

test('redactObject honours options.maxDepth', () => {
  const value = { a: { b: { c: { d: 'x' } } } };
  assert.deepEqual(redactObject(value, { maxDepth: 2 }), {
    a: { b: { c: '[DEPTH_LIMIT]' } },
  });
});

test('redaction still works inside nested objects and arrays after the circular/depth fix', () => {
  assert.deepEqual(
    redactObject({
      user: { email: 'a@b.com', password: 'hunter2' },
      tags: ['x@y.com', { note: 'mail a@b.com' }],
    }),
    {
      user: { email: '[EMAIL]', password: '[PASSWORD]' },
      tags: ['[EMAIL]', { note: 'mail [EMAIL]' }],
    }
  );
});

// --- Issue #24: email regex was quadratic on long digit-dash runs ---

test('email pattern stays fast on a long digit-dash run with no @', () => {
  const input = '1-'.repeat(40000); // 80k chars
  const start = process.hrtime.bigint();
  const out = redact(input, { only: ['email'] });
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert.equal(out, input);
  // Was several seconds before the fix; generous bound to avoid CI flakiness.
  assert.ok(ms < 1000, `redaction took ${ms.toFixed(0)} ms`);
});

test('a real email at the end of a long digit-dash run is still redacted', () => {
  assert.equal(
    redact('1-'.repeat(1000) + 'ana@example.com', { only: ['email'] }),
    '[EMAIL]'
  );
  assert.equal(redact('id 1-2-3 mail ana-b@example.com', { only: ['email'] }), 'id 1-2-3 mail [EMAIL]');
});

// --- Issue #20: AWS-style compound secret key names ---

test('genericApiKey redacts aws_secret_access_key and secret_access_key values', () => {
  const value = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
  assert.equal(redact(`aws_secret_access_key = ${value}`), 'aws_secret_access_key = [API_KEY]');
  assert.equal(redact(`secret_access_key = ${value}`), 'secret_access_key = [API_KEY]');
  assert.equal(redact(`AWS_SECRET_ACCESS_KEY=${value}`), 'AWS_SECRET_ACCESS_KEY=[API_KEY]');
  assert.equal(redact(`aws-secret-access-key: ${value}`), 'aws-secret-access-key: [API_KEY]');
  assert.equal(redact(`SecretAccessKey = "${value}"`), 'SecretAccessKey = "[API_KEY]"');
});

test('plain secret = ... still works and unrelated compound names are untouched', () => {
  assert.equal(redact('secret = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'), 'secret = [API_KEY]');
  assert.equal(redact('secret_access_key_id = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'), 'secret_access_key_id = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY');
});

// --- Issue #37: newer Stripe / OpenAI / Slack / AWS token formats ---

// Bodies are built at runtime so no key-shaped literal is committed (secret
// scanners flag those). They are deliberately obvious placeholders.
const body24 = () => 'a'.repeat(24);
const body16 = () => 'ab'.repeat(8);
const awsBody16 = () => 'A1'.repeat(8);

test('redacts Stripe restricted keys (rk_live_ / rk_test_) as API keys', () => {
  assert.equal(redact(`key rk_live_${body24()}`), 'key [API_KEY]');
  assert.equal(redact(`key rk_test_${body24()}`), 'key [API_KEY]');
  const found = findSensitive(`key rk_live_${body24()}`);
  assert.ok(found.some((f) => f.type === 'stripeKey'));
});

test('redacts OpenAI service account keys (sk-svcacct-) as API keys', () => {
  assert.equal(redact(`key sk-svcacct-${body24()}`), 'key [API_KEY]');
  const found = findSensitive(`key sk-svcacct-${body24()}`);
  assert.ok(found.some((f) => f.type === 'openaiKey'));
});

// --- Issue #74: Anthropic Claude API keys ---

test('redacts Anthropic Claude API keys as API keys', () => {
  const body = 'A'.repeat(93) + 'AA';
  const api03 = `sk-ant-api03-${body}`;
  const admin01 = `sk-ant-admin01-${body}`;
  assert.equal(redact(`key ${api03}`), 'key [API_KEY]');
  assert.equal(redact(`key ${admin01}`), 'key [API_KEY]');
  assert.deepEqual(findSensitive(`key ${api03}`, { only: ['anthropicApiKey'] }), [
    { type: 'anthropicApiKey', value: api03, index: 4 },
  ]);
});

test('Anthropic API key near misses stay untouched', () => {
  const body = 'A'.repeat(93) + 'AA';
  const inputs = [
    'sk-ant-api03-short',
    `sk-ant-api03-${'A'.repeat(10)}`,
    `sk-ant-api03-${'A'.repeat(92)}AA`,
    `sk-ant-api03-${'A'.repeat(94)}AA`,
    `sk-ant-api03-${'A'.repeat(93)}AB`,
    `sk-ant-api03-${'A'.repeat(93)}A!`,
    `sk-ant-admin01-${'A'.repeat(92)}AA`,
    `sk-ant-api03-${body}extra`,
    'plain text with sk-ant-api03- inside',
  ];
  for (const input of inputs) {
    assert.equal(redact(input), input);
    assert.deepEqual(findSensitive(input, { only: ['anthropicApiKey'] }), []);
  }
});

test('Anthropic API key embedded after hyphen or underscore stays untouched', () => {
  const body = 'A'.repeat(93) + 'AA';
  const api03 = `sk-ant-api03-${body}`;
  const hyphenPrefixed = `prefix-${api03}`;
  const underscorePrefixed = `prefix_${api03}`;
  assert.equal(redact(hyphenPrefixed), hyphenPrefixed);
  assert.equal(redact(underscorePrefixed), underscorePrefixed);
  assert.deepEqual(findSensitive(hyphenPrefixed, { only: ['anthropicApiKey'] }), []);
  assert.deepEqual(findSensitive(underscorePrefixed, { only: ['anthropicApiKey'] }), []);
});

test('redacts Slack xoxe- tokens as tokens', () => {
  assert.equal(redact(`value xoxe-${body16()}`), 'value [TOKEN]');
  const found = findSensitive(`value xoxe-${body16()}`);
  assert.ok(found.some((f) => f.type === 'slackToken'));
});

test('redacts AWS temporary session keys (ASIA...) as AWS keys', () => {
  assert.equal(redact(`key ASIA${awsBody16()}`), 'key [AWS_KEY]');
  const found = findSensitive(`key ASIA${awsBody16()}`);
  assert.ok(found.some((f) => f.type === 'awsAccessKey'));
});

test('new formats keep existing controls: publishable keys stay, old formats still redact', () => {
  // Stripe publishable keys are not secrets and must stay visible.
  assert.equal(redact(`key pk_live_${body24()}`), `key pk_live_${body24()}`);
  // Legacy formats keep working.
  assert.equal(redact(`key sk_live_${body24()}`), 'key [API_KEY]');
  assert.equal(redact('token ghp_abcdefghij1234567890'), 'token [TOKEN]');
  assert.equal(redact('key AKIAIOSFODNN7EXAMPLE'), 'key [AWS_KEY]');
  // Near misses of the new prefixes are not redacted.
  assert.equal(redact('key rk_live_short'), 'key rk_live_short');
  assert.equal(redact('key pk_test_' + body24()), 'key pk_test_' + body24());
  assert.equal(redact('value xoxe-short'), 'value xoxe-short');
  // Existing OpenAI project keys still work beside svcacct.
  assert.equal(redact(`key sk-proj-${body24()}`), 'key [API_KEY]');
});

// --- Issue #39: over-long AKIA/ASIA access key ids ---

// Deliberately obvious placeholders built at runtime (no key-shaped literals).
const awsBody17 = () => 'A1'.repeat(8) + 'Z'; // 17 chars -> 21 total
const awsBody24 = () => 'A1'.repeat(12);      // 24 chars -> 28 total

test('redacts over-long AKIA/ASIA access key ids as AWS keys', () => {
  for (const prefix of ['AKIA', 'ASIA']) {
    for (const body of [awsBody17(), awsBody24()]) {
      assert.equal(redact(`key ${prefix}${body}`), 'key [AWS_KEY]');
      const found = findSensitive(`key ${prefix}${body}`);
      assert.ok(found.some((f) => f.type === 'awsAccessKey'));
    }
  }
});

test('over-long AWS keys keep existing length boundaries', () => {
  // The standard 20-char key still redacts.
  assert.equal(redact(`key AKIA${awsBody16()}`), 'key [AWS_KEY]');
  // Too-short values are left alone.
  assert.equal(redact(`key AKIA${'A1'.repeat(4)}`), `key AKIA${'A1'.repeat(4)}`);
  // Word boundary still holds: a trailing lowercase letter breaks the match.
  const nonKey = `AKIA${awsBody16()}abc`;
  assert.equal(redact(`key ${nonKey}`), `key ${nonKey}`);
});

// --- Issue #35: genericApiKey left base64 tails (+ / =) unredacted ---

test('genericApiKey redacts base64 values containing + in full', () => {
  assert.equal(
    redact('aws_secret_access_key = abcDEF123+GhIjKlMnOpQrStUvWx'),
    'aws_secret_access_key = [API_KEY]'
  );
  assert.equal(redact('secret = abcDEF123+GhIjKlMnOpQrStUvWx'), 'secret = [API_KEY]');
  assert.equal(redact('token = abcDEF123+GhIjKlMnOpQrStUvWx'), 'token = [API_KEY]');
});

test('genericApiKey redacts base64 padding at the end of a value', () => {
  assert.equal(
    redact('aws_secret_access_key = abcDEF1234567890Yz=='),
    'aws_secret_access_key = [API_KEY]'
  );
  // A closing quote is not swallowed when the value ends in padding.
  assert.equal(redact('secret = "abcDEF123+GhIjKlMnOpQrStUvWx=="'), 'secret = "[API_KEY]"');
});

test('genericApiKey redacts a value made of + / = plus alphanumerics', () => {
  assert.equal(redact('token = ++==abcDEF123456'), 'token = [API_KEY]');
  // The 8-character minimum still applies to short values.
  assert.equal(redact('secret = abc=='), 'secret = abc==');
});

// --- Issue #23: redactObject silently dropped symbol-keyed properties ---

test('redactObject preserves symbol-keyed properties and redacts their values', () => {
  const sym = Symbol('note');
  const out = redactObject({ user: 'ana', [sym]: 'contact ana@example.com' });
  assert.equal(Object.getOwnPropertySymbols(out).length, 1);
  assert.equal(out[sym], 'contact [EMAIL]');
});

test('redactObject redacts values under symbol keys with sensitive descriptions', () => {
  const symPassword = Symbol('password');
  assert.equal(redactObject({ [symPassword]: 'hunter2' })[symPassword], '[PASSWORD]');
  const symApiKey = Symbol('api_key');
  assert.equal(redactObject({ [symApiKey]: 'hunter2' })[symApiKey], '[API_KEY]');
  // A symbol with no description is preserved and content-redacted.
  const symAnon = Symbol();
  assert.equal(redactObject({ [symAnon]: 'ana@example.com' })[symAnon], '[EMAIL]');
});

test('redactObject recurses into objects stored under symbol keys', () => {
  const sym = Symbol('meta');
  const out = redactObject({ [sym]: { email: 'a@b.com' } });
  assert.deepEqual(out[sym], { email: '[EMAIL]' });
});

test('redactObject treats non-enumerable keys the same for symbols and strings', () => {
  const sym = Symbol('hidden');
  const input = { visible: 'ana@example.com' };
  Object.defineProperty(input, sym, { value: 'hunter2', enumerable: false });
  Object.defineProperty(input, 'hiddenString', { value: 'hunter2', enumerable: false });
  const out = redactObject(input);
  assert.equal(Object.getOwnPropertySymbols(out).length, 0);
  assert.equal('hiddenString' in out, false);
  assert.equal(out.visible, '[EMAIL]');
});

test('redactObject handles a symbol-keyed self-reference without throwing', () => {
  const sym = Symbol('self');
  const input = { name: 'ana' };
  input[sym] = input;
  const out = redactObject(input);
  assert.equal(out[sym], '[Circular]');
});

// --- Connection strings: passwords in mongodb / postgres / mysql / redis / amqp URLs ---

test('redacts passwords in connection strings, keeping scheme, user and host', () => {
  assert.equal(redact('mongodb://user:PASS@host'), 'mongodb://user:[PASSWORD]@host');
  assert.equal(redact('postgres://user:PASS@host:5432/db'), 'postgres://user:[PASSWORD]@host:5432/db');
  assert.equal(redact('mysql://user:PASS@host/db'), 'mysql://user:[PASSWORD]@host/db');
  assert.equal(redact('amqp://guest:PASS@host/vhost'), 'amqp://guest:[PASSWORD]@host/vhost');
  assert.equal(
    redact('mongodb+srv://user:PASS@cluster.example.net/db'),
    'mongodb+srv://user:[PASSWORD]@cluster.example.net/db'
  );
});

test('redacts connection-string passwords when there is no username (redis style)', () => {
  assert.equal(redact('redis://:PASS@host:6379'), 'redis://:[PASSWORD]@host:6379');
  assert.equal(redact('rediss://:PASS@host'), 'rediss://:[PASSWORD]@host');
});

test('redacts connection-string passwords containing special characters', () => {
  // A password containing '@' is redacted in full, not just up to the '@'.
  assert.equal(redact('postgres://user:p@ssw0rd@host/db'), 'postgres://user:[PASSWORD]@host/db');
  assert.equal(redact('mysql://user:p@ss:w0rd!#$%&*@host/db'), 'mysql://user:[PASSWORD]@host/db');
});

test('connection strings without a password are left alone', () => {
  assert.equal(redact('mongodb://user@host/db'), 'mongodb://user@host/db');
  assert.equal(redact('mongodb://host:27017/db'), 'mongodb://host:27017/db');
  assert.equal(redact('mongodb://user:@host/db'), 'mongodb://user:@host/db');
});

test('redacts every connection string in a longer string', () => {
  assert.equal(
    redact('primary mongodb://u1:PASS1@h1, replica postgres://u2:PASS2@h2 done'),
    'primary mongodb://u1:[PASSWORD]@h1, replica postgres://u2:[PASSWORD]@h2 done'
  );
});

test('connectionString respects except / keepLabels and is reported by findSensitive', () => {
  assert.equal(
    redact('mongodb://user:PASS@host', { except: ['connectionString', 'urlPassword'] }),
    'mongodb://user:PASS@host'
  );
  assert.equal(redact('mongodb://user:PASS@host', { keepLabels: false }), 'mongodb://user:[REDACTED]@host');
  const found = findSensitive('mongodb://user:PASS@host');
  assert.ok(found.some((f) => f.type === 'connectionString'));
});

// --- Issue #55: Sentry DSNs are redacted as DSNs, not mangled as emails ---

test('redacts a hosted Sentry DSN key as a DSN, keeping host and project id', () => {
  assert.equal(
    redact('DSN https://abc123def456@o12345.ingest.sentry.io/67890'),
    'DSN https://[DSN]@o12345.ingest.sentry.io/67890'
  );
});

test('redacts a Sentry DSN with a region subdomain as a DSN', () => {
  assert.equal(
    redact('https://pubkey@o12345.ingest.us.sentry.io/42'),
    'https://[DSN]@o12345.ingest.us.sentry.io/42'
  );
});

test('redacts a self-hosted Sentry DSN as a DSN', () => {
  assert.equal(
    redact('https://pubkey@sentry.example.com/7'),
    'https://[DSN]@sentry.example.com/7'
  );
});

test('an ordinary email is still redacted as an email, not a DSN', () => {
  assert.equal(redact('Contact ana@example.com'), 'Contact [EMAIL]');
  const found = findSensitive('Contact ana@example.com', { only: ['sentryDsn', 'email'] });
  assert.deepEqual(found.map((f) => f.type), ['email']);
});

test('a Sentry DSN is reported by findSensitive as sentryDsn', () => {
  const found = findSensitive('https://abc123@o1.ingest.sentry.io/9', { only: ['sentryDsn'] });
  assert.deepEqual(found.map((f) => f.type), ['sentryDsn']);
});

test('sentryDsn honours only / except / keepLabels', () => {
  const dsn = 'https://abc123@o1.ingest.sentry.io/9';
  assert.equal(redact(dsn, { except: ['sentryDsn'] }), 'https://[EMAIL]/9');
  assert.equal(redact(dsn, { keepLabels: false, replacement: '***' }), 'https://***@o1.ingest.sentry.io/9');
  assert.equal(redact(dsn, { labels: { sentryDsn: '[S]' } }), 'https://[S]@o1.ingest.sentry.io/9');
});

test('a URL with userinfo but no numeric project id is not mistaken for a DSN', () => {
  assert.deepEqual(findSensitive('https://user@example.com/path', { only: ['sentryDsn'] }), []);
  // The email inside it is still redacted as an email, not as a DSN.
  assert.equal(redact('https://user@example.com/path'), 'https://[EMAIL]/path');
});

test('a host that merely contains "sentry" is not a DSN', () => {
  // "notsentry" is one label, not the "sentry" label: the key falls back
  // to the email pattern, which redacts the whole address as an email.
  assert.equal(
    redact('see https://publickey@notsentry.example.com/42 end'),
    'see https://[EMAIL]/42 end'
  );
  assert.equal(
    redact('see https://publickey@sentry.example.com/42 end'),
    'see https://[DSN]@sentry.example.com/42 end'
  );
});


// --- Issue #36: GitHub fine-grained personal access tokens (github_pat_...) ---

// Deliberately obvious placeholder built at runtime (no key-shaped literal):
// a long run of letters, digits and underscores, like a real fine-grained PAT body.
const patBody = () => 'a1_'.repeat(20);

test('redacts a GitHub fine-grained personal access token as a token', () => {
  assert.equal(redact(`token github_pat_${patBody()}`), 'token [TOKEN]');
  const found = findSensitive(`token github_pat_${patBody()}`);
  assert.ok(found.some((f) => f.type === 'githubToken'));
});

test('a short github_pat_ string is not a token and stays untouched', () => {
  assert.equal(redact('token github_pat_short'), 'token github_pat_short');
  assert.deepEqual(findSensitive('token github_pat_short', { only: ['githubToken'] }), []);
  assert.equal(redact('see github_pat_ in the docs'), 'see github_pat_ in the docs');
});

test('classic GitHub tokens still redact beside fine-grained ones', () => {
  assert.equal(redact('token ghp_abcdefghij1234567890'), 'token [TOKEN]');
  assert.equal(
    redact(`a github_pat_${patBody()} and ghp_abcdefghij1234567890 here`),
    'a [TOKEN] and [TOKEN] here'
  );
});

// Placeholder-only URLs, assembled so no key-shaped literal is committed.
const webhook = (host = 'hooks.slack.com') =>
  `https://${host}/services/T00000000/B00000000/${'X'.repeat(24)}`;

test('redacts Slack incoming webhooks, including GovSlack', () => {
  assert.equal(redact(webhook()), '[WEBHOOK]');
  assert.equal(redact(webhook('hooks.slack-gov.com')), '[WEBHOOK]');
});

test('preserves ordinary Slack links and other hosts', () => {
  for (const text of [
    'https://slack.com/features',
    'https://hooks.slack.com/',
    'https://hooks.slack.com/services/T00000000/B00000000',
    'https://example.com/services/TEAM/CHANNEL/PLACEHOLDER',
    webhook('hooks.slack.com.example.com'),
    webhook('not-hooks.slack.com'),
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text), []);
  }
});

test('redacts each webhook without consuming log punctuation', () => {
  const text = `Notify <${webhook()}>, retry (${webhook('hooks.slack-gov.com')}).`;
  assert.equal(redact(text), 'Notify <[WEBHOOK]>, retry ([WEBHOOK]).');
});

test('redacts webhook strings inside nested log records', () => {
  const records = { records: [{ destination: webhook() }, [webhook()]] };
  assert.deepEqual(redactObject(records), {
    records: [{ destination: '[WEBHOOK]' }, ['[WEBHOOK]']],
  });
});

test('Slack webhook redaction honours pattern filters and replacement labels', () => {
  const url = webhook();
  assert.equal(redact(url, { only: ['slackWebhook'] }), '[WEBHOOK]');
  assert.equal(redact(url, { except: ['slackWebhook'] }), url);
  assert.equal(redact(url, { only: ['email'] }), url);
  assert.equal(redact(url, { labels: { slackWebhook: '[SLACK]' } }), '[SLACK]');
  assert.equal(redact(url, {
    labels: { slackWebhook: '[SLACK]' }, keepLabels: false, replacement: '***',
  }), '***');
});

test('findSensitive reports webhook type, full value, and log offset', () => {
  const url = webhook();
  assert.deepEqual(findSensitive(`send ${url}`, { only: ['slackWebhook'] }), [
    { type: 'slackWebhook', value: url, index: 5 },
  ]);
  assert.deepEqual(findSensitive(url, { except: ['slackWebhook'] }), []);
});

// --- Issue #44: Mailchimp API keys ---

// Obvious placeholder assembled at runtime so no key-shaped literal is
// committed (secret scanners flag those): 32 lowercase hex chars + suffix.
const mailchimpBody = () => 'a'.repeat(32);

test('redacts Mailchimp API keys as API keys', () => {
  const key = `${mailchimpBody()}-us14`;
  assert.equal(redact(`key ${key}`), 'key [API_KEY]');
  assert.equal(redact(`key ${mailchimpBody()}-us1`), 'key [API_KEY]');
  const found = findSensitive(`key ${key}`);
  assert.ok(found.some((f) => f.type === 'mailchimpKey' && f.value === key));
});

test('leaves a bare 32-character hex string (likely a hash) untouched', () => {
  const hash = mailchimpBody();
  assert.equal(redact(`hash ${hash}`), `hash ${hash}`);
  assert.deepEqual(findSensitive(hash, { only: ['mailchimpKey'] }), []);
});

test('Mailchimp key near misses stay untouched', () => {
  const short = `${'a'.repeat(31)}-us14`;
  const longSuffix = `${mailchimpBody()}-us140`;
  assert.equal(redact(`key ${short}`), `key ${short}`);
  assert.equal(redact(`key ${longSuffix}`), `key ${longSuffix}`);
});

test('mailchimpKey honours pattern filters and labels', () => {
  const key = `${mailchimpBody()}-us14`;
  assert.equal(redact(key, { except: ['mailchimpKey'] }), key);
  assert.equal(redact(key, { labels: { mailchimpKey: '[MC]' } }), '[MC]');
  assert.equal(redact(key, { keepLabels: false, replacement: '***' }), '***');
});

// --- Issue #50: Hugging Face tokens (hf_...) ---

// Obvious placeholder assembled at runtime so no token-shaped literal is
// committed: `hf_` followed by the documented 34-character body.
const hfToken = () => `hf_${'a'.repeat(34)}`;

test('redacts a Hugging Face token as a token', () => {
  const token = hfToken();
  assert.equal(redact(`token ${token}`), 'token [TOKEN]');
  const found = findSensitive(`token ${token}`);
  assert.ok(found.some((f) => f.type === 'huggingFaceToken' && f.value === token));
});

test('short hf_ strings and near misses stay untouched', () => {
  for (const text of [
    'hf_short',
    'hf_example',
    `hf_${'a'.repeat(33)}`,
    'see hf_ in the docs',
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['huggingFaceToken'] }), []);
  }
});

test('huggingFaceToken honours pattern filters and labels', () => {
  const token = hfToken();
  assert.equal(redact(token, { except: ['huggingFaceToken'] }), token);
  assert.equal(redact(token, { only: ['huggingFaceToken'] }), '[TOKEN]');
  assert.equal(redact(token, { labels: { huggingFaceToken: '[HF]' } }), '[HF]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

// --- Issue #104: Replicate API tokens (r8_...) ---

// Placeholder assembled at runtime so no token-shaped literal is committed:
// `r8_` followed by a 37-character body (40 characters in total).
const replicateToken = () => `r8_${'a'.repeat(37)}`;

test('redacts a Replicate API token as an API key', () => {
  const token = replicateToken();
  assert.equal(redact(`token ${token}`), 'token [API_KEY]');
  assert.equal(redact(`REPLICATE_API_TOKEN=${token}`), 'REPLICATE_API_TOKEN=[API_KEY]');
  assert.equal(redact(`{"token":"${token}"}`), '{"token":"[API_KEY]"}');
  const found = findSensitive(`token ${token}`);
  assert.ok(found.some((f) => f.type === 'replicateApiToken' && f.value === token));
});

test('short r8_ strings and near misses stay untouched', () => {
  for (const text of [
    'r8_',
    'r8_example',
    'r8_...',
    `r8_${'a'.repeat(36)}`,
    `r8_${'a'.repeat(38)}`,
    `r8-${'a'.repeat(37)}`,
    `xr8_${'a'.repeat(37)}`,
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['replicateApiToken'] }), []);
  }
});

test('replicateApiToken honours pattern filters and labels', () => {
  const token = replicateToken();
  assert.equal(redact(token, { except: ['replicateApiToken'] }), token);
  assert.equal(redact(token, { only: ['replicateApiToken'] }), '[API_KEY]');
  assert.equal(redact(token, { labels: { replicateApiToken: '[REPLICATE]' } }), '[REPLICATE]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

// --- Issue #95: New Relic user API keys (NRAK-...) ---

// Placeholder assembled at runtime so no key-shaped literal is committed:
// `NRAK-` followed by a 27-character body that includes a digit.
const newRelicKey = () => `NRAK-${'a'.repeat(26)}0`;

test('redacts a New Relic user API key as an API key', () => {
  const key = newRelicKey();
  assert.equal(redact(key), '[API_KEY]');
  assert.equal(redact(`Use ${key} for NerdGraph.`), 'Use [API_KEY] for NerdGraph.');
  assert.equal(redact(`NEW_RELIC_API_KEY=${key}`), 'NEW_RELIC_API_KEY=[API_KEY]');
  assert.equal(redact(`{"Api-Key":"${key}"}`), '{"Api-Key":"[API_KEY]"}');
  const found = findSensitive(`key ${key}`);
  assert.ok(found.some((f) => f.type === 'newRelicApiKey' && f.value === key));
});

test('New Relic near misses stay untouched', () => {
  for (const text of [
    'NRAK-',
    'NRAK-example',
    `NRAK-${'a'.repeat(26)}`,
    `NRAK-${'a'.repeat(28)}`,
    `NRAK-${'a'.repeat(27)}A`,
    `NRAK-${'a'.repeat(27)}_`,
    `NRAK_${'a'.repeat(27)}`,
    `nrak-${'a'.repeat(27)}`,
    `xNRAK-${'a'.repeat(27)}`,
    `NRJS-${'a'.repeat(27)}`,
    `NRII-${'a'.repeat(27)}`,
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['newRelicApiKey'] }), []);
  }
});

test('newRelicApiKey honours pattern filters and labels', () => {
  const key = newRelicKey();
  assert.equal(redact(key, { except: ['newRelicApiKey'] }), key);
  assert.equal(redact(key, { only: ['newRelicApiKey'] }), '[API_KEY]');
  assert.equal(redact(key, { labels: { newRelicApiKey: '[NEW_RELIC]' } }), '[NEW_RELIC]');
  assert.equal(redact(key, { keepLabels: false, replacement: '***' }), '***');
});

// --- Issue #98: Datadog API keys and application keys (context-bound) ---

// Placeholders assembled at runtime so no key-shaped literal is committed:
// a 32-hex API key and a 40-hex application key. The two differ so a swapped
// or merged match is visible in the assertions.
const DD_API = '0123456789abcdef'.repeat(2);
const DD_APP = 'fedcba9876543210'.repeat(2) + 'fedcba98';
const DD_ONLY = { only: ['datadogApiKey', 'datadogAppKey'] };

// Each case: [input, expected output with the value replaced by [API_KEY]].
const DATADOG_REDACTED = [
  // API key, env-var / config / header / sentence styles
  [`DD_API_KEY=${DD_API}`, 'DD_API_KEY=[API_KEY]'],
  [`DATADOG_API_KEY=${DD_API}`, 'DATADOG_API_KEY=[API_KEY]'],
  [`export DD_API_KEY=${DD_API}`, 'export DD_API_KEY=[API_KEY]'],
  [`datadog_api_key: ${DD_API}`, 'datadog_api_key: [API_KEY]'],
  [`DD-API-KEY: ${DD_API}`, 'DD-API-KEY: [API_KEY]'],
  [`curl -H "DD-API-KEY: ${DD_API}" https://api.datadoghq.com`, 'curl -H "DD-API-KEY: [API_KEY]" https://api.datadoghq.com'],
  [`Set DD_API_KEY=${DD_API} before starting.`, 'Set DD_API_KEY=[API_KEY] before starting.'],
  // application key, same styles
  [`DD_APP_KEY=${DD_APP}`, 'DD_APP_KEY=[API_KEY]'],
  [`DD_APPLICATION_KEY=${DD_APP}`, 'DD_APPLICATION_KEY=[API_KEY]'],
  [`DATADOG_APP_KEY=${DD_APP}`, 'DATADOG_APP_KEY=[API_KEY]'],
  [`datadog_application_key: ${DD_APP}`, 'datadog_application_key: [API_KEY]'],
  [`DD-APPLICATION-KEY: ${DD_APP}`, 'DD-APPLICATION-KEY: [API_KEY]'],
  [`curl -H "DD-APPLICATION-KEY: ${DD_APP}" https://api.datadoghq.com`, 'curl -H "DD-APPLICATION-KEY: [API_KEY]" https://api.datadoghq.com'],
  [`Set DD_APP_KEY=${DD_APP} before starting.`, 'Set DD_APP_KEY=[API_KEY] before starting.'],
  // quoting
  [`DD_API_KEY="${DD_API}"`, 'DD_API_KEY="[API_KEY]"'],
  [`DD_API_KEY='${DD_API}'`, "DD_API_KEY='[API_KEY]'"],
  [`DD_APP_KEY="${DD_APP}"`, 'DD_APP_KEY="[API_KEY]"'],
  [`DD_API_KEY: "${DD_API}"`, 'DD_API_KEY: "[API_KEY]"'],
  [`{"DD-API-KEY": "${DD_API}"}`, '{"DD-API-KEY": "[API_KEY]"}'],
  [`{"DD_APP_KEY":"${DD_APP}"}`, '{"DD_APP_KEY":"[API_KEY]"}'],
  // separators, case, prefixes
  [`DD_API_KEY = ${DD_API}`, 'DD_API_KEY = [API_KEY]'],
  [`dd_api_key=${DD_API}`, 'dd_api_key=[API_KEY]'],
  [`Dd-Api-Key: ${DD_API}`, 'Dd-Api-Key: [API_KEY]'],
  [`datadogApiKey: ${DD_API}`, 'datadogApiKey: [API_KEY]'],
  [`TF_VAR_datadog_api_key=${DD_API}`, 'TF_VAR_datadog_api_key=[API_KEY]'],
  // application key without a Datadog prefix (client libraries, config files)
  [`app_key: ${DD_APP}`, 'app_key: [API_KEY]'],
  [`application_key: "${DD_APP}"`, 'application_key: "[API_KEY]"'],
  [`initialize(app_key='${DD_APP}')`, "initialize(app_key='[API_KEY]')"],
  [`dogrc --app_key=${DD_APP}`, 'dogrc --app_key=[API_KEY]'],
  // several keys, and neighbouring text that must survive
  [`- DD_API_KEY=${DD_API}\n- DD_APP_KEY=${DD_APP}`, '- DD_API_KEY=[API_KEY]\n- DD_APP_KEY=[API_KEY]'],
  [
    `host=web-1 DD_API_KEY=${DD_API} DD_APP_KEY=${DD_APP} commit=${DD_APP} md5=${DD_API}`,
    `host=web-1 DD_API_KEY=[API_KEY] DD_APP_KEY=[API_KEY] commit=${DD_APP} md5=${DD_API}`,
  ],
  // a bare api_key in datadog.yaml is covered by the existing genericApiKey
  [`api_key: ${DD_API}`, 'api_key: [API_KEY]'],
];

test('redacts Datadog API and application keys only after a key name', () => {
  for (const [input, expected] of DATADOG_REDACTED) {
    assert.equal(redact(input), expected, input);
  }
});

test('findSensitive reports Datadog keys with their pattern type', () => {
  for (const [text, type] of [
    [`DD_API_KEY=${DD_API}`, 'datadogApiKey'],
    [`DD-API-KEY: ${DD_API}`, 'datadogApiKey'],
    [`DD_APP_KEY=${DD_APP}`, 'datadogAppKey'],
    [`DD-APPLICATION-KEY: ${DD_APP}`, 'datadogAppKey'],
  ]) {
    const found = findSensitive(text, DD_ONLY);
    assert.deepEqual(found.map((f) => f.type), [type], text);
    assert.ok(found[0].value.endsWith(type === 'datadogApiKey' ? DD_API : DD_APP), text);
  }
});

test('bare hashes and values without a Datadog key name are not redacted', () => {
  for (const text of [
    DD_API,
    DD_APP,
    `md5: ${DD_API}`,
    `md5=${DD_API}`,
    `sha1: ${DD_APP}`,
    `commit ${DD_APP}`,
    `git checkout ${DD_APP}`,
    `checksum=${DD_API}`,
    `API_KEY_ID=${DD_API}`,
    `APP_KEY=${DD_API}`,
    `app_key_id=${DD_APP}`,
    `MYAPP_KEY=${DD_APP}`,
    `MY_APP_KEY=${DD_APP}`,
    `MY-APP-KEY: ${DD_APP}`,
    `X-APP-KEY: ${DD_APP}`,
    `APP_KEY=base64:${DD_APP}`,
    `DD_SITE=${DD_API}`,
    `DD_CLIENT_TOKEN=${DD_API}`,
    `DD_API_KEY_FILE=${DD_API}`,
    `ADD_API_KEY=${DD_API}`,
    'DD_API_KEY=',
    'DD_API_KEY=<redacted>',
    `DD_API_KEY=\n${DD_API}`,
    `DD_API_KEY and ${DD_API}`,
  ]) {
    assert.equal(redact(text), text, text);
    assert.deepEqual(findSensitive(text, DD_ONLY), [], text);
  }
});

test('Datadog near misses: wrong length or non-hex value stay untouched', () => {
  const unchangedByRedact = [
    `DD_API_KEY=${DD_API.slice(1)}`,
    `DD_API_KEY=${DD_API}0`,
    `DD_API_KEY=${DD_APP}`,
    `DD_API_KEY=${DD_API.slice(0, 31)}g`,
    `DD_API_KEY=${DD_API}g`,
    `DD_API_KEY=${DD_API}_old`,
    `DD_API_KEY=${DD_API}-prod`,
    `DD_API_KEY="${DD_API}0"`,
    `DD_APP_KEY=${DD_APP.slice(1)}`,
    `DD_APP_KEY=${DD_APP}0`,
    `DD_APP_KEY=${DD_API}`,
    `DD_APP_KEY=${DD_APP.slice(0, 39)}z`,
    `DD_APP_KEY=${DD_APP}_old`,
  ];
  // Header names are also seen by the existing genericApiKey pattern, which
  // redacts any 8+ character value, so only the new patterns are checked.
  const headerNearMisses = [`DD-API-KEY: ${DD_API.slice(1)}`, `DD-APPLICATION-KEY: ${DD_APP}0`];
  for (const text of unchangedByRedact) assert.equal(redact(text), text, text);
  for (const text of [...unchangedByRedact, ...headerNearMisses]) {
    assert.deepEqual(findSensitive(text, DD_ONLY), [], text);
  }
});

test('datadogApiKey and datadogAppKey honour pattern filters and labels', () => {
  for (const [name, text, expected] of [
    ['datadogApiKey', `DD_API_KEY=${DD_API}`, 'DD_API_KEY='],
    ['datadogAppKey', `DD_APP_KEY=${DD_APP}`, 'DD_APP_KEY='],
  ]) {
    const other = name === 'datadogApiKey' ? 'datadogAppKey' : 'datadogApiKey';
    assert.equal(redact(text, { except: [name] }), text);
    assert.equal(redact(text, { only: [other] }), text);
    assert.equal(redact(text, { only: [name] }), `${expected}[API_KEY]`);
    assert.equal(redact(text, { labels: { [name]: '[DATADOG]' } }), `${expected}[DATADOG]`);
    assert.equal(redact(text, { keepLabels: false, replacement: '***' }), `${expected}***`);
  }
});

// --- Issue #79: Figma personal access tokens (figd_...) ---

// Placeholder assembled at runtime so no token-shaped literal is
// committed: `figd_` followed by a 40-character body.
const figmaToken = () => `figd_${'a'.repeat(40)}`;

test('redacts a Figma personal access token as a token', () => {
  const token = figmaToken();
  assert.equal(redact(`X-Figma-Token: ${token}`), 'X-Figma-Token: [TOKEN]');
  assert.equal(redact(`token ${token}`), 'token [TOKEN]');
  const found = findSensitive(`token ${token}`);
  assert.ok(found.some((f) => f.type === 'figmaToken' && f.value === token));
});

test('short figd_ strings and near misses stay untouched', () => {
  for (const text of [
    'figd_short',
    'figd_...',
    `figd_${'a'.repeat(39)}`,
    'see figd_ in the docs',
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['figmaToken'] }), []);
  }
});

test('figmaToken honours pattern filters and labels', () => {
  const token = figmaToken();
  assert.equal(redact(token, { except: ['figmaToken'] }), token);
  assert.equal(redact(token, { only: ['figmaToken'] }), '[TOKEN]');
  assert.equal(redact(token, { labels: { figmaToken: '[FIGMA]' } }), '[FIGMA]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

// --- Issue #18: npm access tokens (npm_...) ---

// Placeholder assembled at runtime so no token-shaped literal is
// committed: `npm_` followed by a 36-character body.
const npmToken = () => `npm_${'a'.repeat(36)}`;

test('redacts an npm access token as a token', () => {
  const token = npmToken();
  assert.equal(redact(`token ${token}`), 'token [TOKEN]');
  assert.equal(redact(`//registry.npmjs.org/:_authToken=${token}`), '//registry.npmjs.org/:_authToken=[TOKEN]');
  const found = findSensitive(`token ${token}`);
  assert.ok(found.some((f) => f.type === 'npmToken' && f.value === token));
});

test('short npm_ strings and near misses stay untouched', () => {
  for (const text of [
    'npm_',
    'npm_short',
    'npm_...',
    `npm_${'a'.repeat(35)}`,
    // 37 characters: the trailing word boundary stops a partial match,
    // so the whole overlong string stays untouched.
    `npm_${'a'.repeat(37)}`,
    'see npm_ in the docs',
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['npmToken'] }), []);
  }
});

test('npmToken honours pattern filters and labels', () => {
  const token = npmToken();
  assert.equal(redact(token, { except: ['npmToken'] }), token);
  assert.equal(redact(token, { only: ['npmToken'] }), '[TOKEN]');
  assert.equal(redact(token, { labels: { npmToken: '[NPM]' } }), '[NPM]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

// Synthetic token bodies only; no live credentials are used in these tests.
test('redacts GitLab access tokens, including full base64url bodies', () => {
  const bodies = ['a'.repeat(20), 'Ab0_'.repeat(5), 'Ab0-'.repeat(5), 'Ab0_-'.repeat(8)];
  for (const body of bodies) {
    const token = 'glpat-' + body;
    assert.equal(redact(token), '[TOKEN]');
    assert.equal(redact(`Using (${token}), retry later.`), 'Using ([TOKEN]), retry later.');
    assert.deepEqual(findSensitive(`token ${token}`), [
      { type: 'gitlabToken', value: token, index: 6 },
    ]);
  }
});

test('GitLab token near misses stay untouched', () => {
  const inputs = [
    'glpat-',
    'glpat-short',
    'glpat-' + 'a'.repeat(19),
    'glpat-' + 'a'.repeat(19) + '.suffix',
    'xglpat-' + 'a'.repeat(20),
    '_glpat-' + 'a'.repeat(20),
    'GLPAT-' + 'a'.repeat(20),
  ];
  for (const input of inputs) {
    assert.equal(redact(input), input);
    assert.deepEqual(findSensitive(input), []);
  }
});

test('gitlabToken honours pattern filters and replacement labels', () => {
  const token = 'glpat-' + 'a'.repeat(20);
  assert.equal(redact(token, { except: ['gitlabToken'] }), token);
  assert.equal(redact(token, { only: ['gitlabToken'] }), '[TOKEN]');
  assert.equal(redact(token, { labels: { gitlabToken: '[GITLAB]' } }), '[GITLAB]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
  assert.deepEqual(findSensitive(token, { only: ['gitlabToken'] }), [
    { type: 'gitlabToken', value: token, index: 0 },
  ]);
  assert.deepEqual(findSensitive(token, { except: ['gitlabToken'] }), []);
});

// Synthetic DigitalOcean tokens; the bodies are assembled only for these tests.
for (const prefix of ['dop_v1_', 'doo_v1_', 'dor_v1_']) {
  test(`redacts DigitalOcean tokens with the ${prefix} prefix`, () => {
    for (const body of ['0123456789abcdef'.repeat(4), 'ABCDEF0123456789'.repeat(4)]) {
      const token = prefix + body;
      assert.equal(redact(token), '[TOKEN]');
      assert.equal(redact(`Using (${token}), retry later.`), 'Using ([TOKEN]), retry later.');
      assert.deepEqual(findSensitive(`using ${token}`), [
        { type: 'digitalOceanToken', value: token, index: 6 },
      ]);
    }
  });
}

test('DigitalOcean token near misses stay untouched', () => {
  const body = 'a'.repeat(64);
  const inputs = [
    body,
    'dox_v1_' + body,
    'dop_v2_' + body,
    'DOP_v1_' + body,
    'xdop_v1_' + body,
    '_dop_v1_' + body,
  ];
  for (const prefix of ['dop_v1_', 'doo_v1_', 'dor_v1_']) {
    inputs.push(prefix, prefix + 'short', prefix + 'a'.repeat(63), prefix + body + 'a');
    inputs.push(prefix + 'a'.repeat(63) + 'g', prefix + body + '_suffix');
  }
  for (const input of inputs) {
    assert.equal(redact(input), input);
    assert.deepEqual(findSensitive(input), []);
  }
});

test('redacts multiple DigitalOcean tokens in log text and nested records', () => {
  const tokens = ['dop_v1_', 'doo_v1_', 'dor_v1_'].map((prefix) => prefix + 'a'.repeat(64));
  assert.equal(redact(tokens.join(', ') + '.'), '[TOKEN], [TOKEN], [TOKEN].');
  assert.deepEqual(redactObject({ records: tokens.map((message) => ({ message })) }), {
    records: [{ message: '[TOKEN]' }, { message: '[TOKEN]' }, { message: '[TOKEN]' }],
  });
});

test('digitalOceanToken honours pattern filters and replacement labels', () => {
  const token = 'dop_v1_' + 'a'.repeat(64);
  assert.equal(redact(token, { only: ['digitalOceanToken'] }), '[TOKEN]');
  assert.equal(redact(token, { except: ['digitalOceanToken'] }), token);
  assert.equal(redact(token, { labels: { digitalOceanToken: '[DIGITALOCEAN]' } }), '[DIGITALOCEAN]');
  assert.equal(redact(token, {
    labels: { digitalOceanToken: '[DIGITALOCEAN]' }, keepLabels: false, replacement: '***',
  }), '***');
  assert.deepEqual(findSensitive(token, { only: ['digitalOceanToken'] }), [
    { type: 'digitalOceanToken', value: token, index: 0 },
  ]);
  assert.deepEqual(findSensitive(token, { except: ['digitalOceanToken'] }), []);
});

// Synthetic tokens in the formats accepted by the Supabase CLI.
for (const prefix of ['sbp_', 'sbp_oauth_', 'sbp_v0_']) {
  test(`redacts Supabase access tokens with the ${prefix} prefix`, () => {
    const token = prefix + '0123456789abcdef'.repeat(2) + '01234567';
    assert.equal(redact(token), '[TOKEN]');
    assert.equal(redact(`Using (${token}), retry later.`), 'Using ([TOKEN]), retry later.');
    assert.deepEqual(findSensitive(`using ${token}`), [
      { type: 'supabaseToken', value: token, index: 6 },
    ]);
  });
}

test('Supabase token near misses stay untouched', () => {
  const body = 'a'.repeat(40);
  const inputs = [body, 'SBP_' + body, 'sbp_v1_' + body, 'sbp_other_' + body];
  for (const prefix of ['sbp_', 'sbp_oauth_', 'sbp_v0_']) {
    inputs.push(prefix, prefix + 'short', prefix + 'a'.repeat(39), prefix + body + 'a');
    inputs.push(prefix + 'a'.repeat(39) + 'g', prefix + 'A'.repeat(40));
    inputs.push('x' + prefix + body, '_' + prefix + body, prefix + body + '_suffix');
  }
  for (const input of inputs) {
    assert.equal(redact(input), input);
    assert.deepEqual(findSensitive(input), []);
  }
});

test('redacts multiple Supabase tokens in text and nested records', () => {
  const tokens = ['sbp_', 'sbp_oauth_', 'sbp_v0_'].map((prefix) => prefix + 'a'.repeat(40));
  const text = tokens.join(', ') + '.';
  assert.equal(redact(text), '[TOKEN], [TOKEN], [TOKEN].');
  assert.deepEqual(findSensitive(text), tokens.map((token) => ({
    type: 'supabaseToken', value: token, index: text.indexOf(token),
  })));
  assert.deepEqual(redactObject({ records: tokens.map((message) => ({ message })) }), {
    records: [{ message: '[TOKEN]' }, { message: '[TOKEN]' }, { message: '[TOKEN]' }],
  });
});

test('supabaseToken honours pattern filters and replacement labels', () => {
  const token = 'sbp_' + 'a'.repeat(40);
  assert.equal(redact(token, { only: ['supabaseToken'] }), '[TOKEN]');
  assert.equal(redact(token, { except: ['supabaseToken'] }), token);
  assert.equal(redact(token, { labels: { supabaseToken: '[SUPABASE]' } }), '[SUPABASE]');
  assert.equal(redact(token, {
    labels: { supabaseToken: '[SUPABASE]' }, keepLabels: false, replacement: '***',
  }), '***');
  assert.deepEqual(findSensitive(token, { only: ['supabaseToken'] }), [
    { type: 'supabaseToken', value: token, index: 0 },
  ]);
  assert.deepEqual(findSensitive(token, { except: ['supabaseToken'] }), []);
});

// --- Issue #78: Notion API tokens (ntn_... / secret_...) ---

// Placeholder bodies built at runtime so no token-shaped literal is
// committed (secret scanners flag those): obvious repeated characters,
// 40 or more long, like a real Notion token body.
const notionBody = () => 'a'.repeat(43);
const notionToken = (prefix = 'ntn_') => prefix + notionBody();

test('redacts Notion API tokens with both prefixes as tokens', () => {
  assert.equal(redact(`token ${notionToken('ntn_')}`), 'token [TOKEN]');
  assert.equal(redact(`token ${notionToken('secret_')}`), 'token [TOKEN]');
  assert.equal(
    redact(`Authorization: Bearer ${notionToken('ntn_')}`),
    'Authorization: Bearer [TOKEN]'
  );
  const found = findSensitive(`token ${notionToken('ntn_')}`);
  assert.ok(found.some((f) => f.type === 'notionToken'));
  assert.deepEqual(findSensitive(`key ${notionToken('secret_')}`, { only: ['notionToken'] }), [
    { type: 'notionToken', value: notionToken('secret_'), index: 4 },
  ]);
});

test('Notion token near misses stay untouched', () => {
  const inputs = [
    'ntn_',
    'secret_',
    'ntn_short',
    'secret_short',
    `ntn_${'a'.repeat(39)}`,
    `secret_${'a'.repeat(39)}`,
    'see ntn_ in the docs',
    'see secret_ in the docs',
  ];
  for (const input of inputs) {
    assert.equal(redact(input), input);
    assert.deepEqual(findSensitive(input, { only: ['notionToken'] }), []);
  }
});

test('Notion tokens do not swallow secret_access_key assignments', () => {
  // `secret_access_key = <value>` is a genericApiKey assignment, not a
  // bare Notion token: the word after `secret_` is too short and has an
  // underscore in it, so the Notion pattern must not match it.
  const value = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
  assert.equal(redact(`secret_access_key = ${value}`), 'secret_access_key = [API_KEY]');
  assert.equal(redact(`aws_secret_access_key = ${value}`), 'aws_secret_access_key = [API_KEY]');
  assert.deepEqual(findSensitive(`secret_access_key = ${value}`, { only: ['notionToken'] }), []);
});

test('notionToken honours pattern filters and replacement labels', () => {
  const token = notionToken();
  assert.equal(redact(token, { only: ['notionToken'] }), '[TOKEN]');
  assert.equal(redact(token, { except: ['notionToken'] }), token);
  assert.equal(redact(token, { labels: { notionToken: '[NOTION]' } }), '[NOTION]');
  assert.equal(redact(token, {
    labels: { notionToken: '[NOTION]' }, keepLabels: false, replacement: '***',
  }), '***');
  assert.deepEqual(findSensitive(token, { only: ['notionToken'] }), [
    { type: 'notionToken', value: token, index: 0 },
  ]);
  assert.deepEqual(findSensitive(token, { except: ['notionToken'] }), []);
});

test('redacts Shopify API access tokens and client secrets', () => {
  const body = 'a'.repeat(32); // 32 lowercase hex characters
  const shpat = `shpat_${body}`;
  const shppa = `shppa_${body}`;
  const shpca = `shpca_${body}`;
  const shpss = `shpss_${body}`;

  assert.equal(redact(`key ${shpat}`), 'key [TOKEN]');
  assert.equal(redact(`key ${shppa}`), 'key [TOKEN]');
  assert.equal(redact(`key ${shpca}`), 'key [TOKEN]');
  assert.equal(redact(`key ${shpss}`), 'key [TOKEN]');

  assert.deepEqual(findSensitive(`key ${shpat}`, { only: ['shopifyToken'] }), [
    { type: 'shopifyToken', value: shpat, index: 4 },
  ]);
});

test('redacts full and compressed IPv6 addresses', () => {
  assert.equal(redact('Connect to 2001:0db8:85a3:0000:0000:8a2e:0370:7334 now'), 'Connect to [IP] now');
  assert.equal(redact('Connect to 2001:db8::1 now'), 'Connect to [IP] now');
  assert.equal(redact('Connect to ::1 now'), 'Connect to [IP] now');
  assert.equal(redact('Route fe80:: and ::ffff:192.0.2.1.'), 'Route [IP] and [IP].');
});

test('leaves colon words that are not IPv6 addresses alone', () => {
  assert.equal(redact('Use std::vector and Foo::Bar'), 'Use std::vector and Foo::Bar');
  assert.equal(redact('At 12:30:45 see note a:b:c'), 'At 12:30:45 see note a:b:c');
  assert.equal(redact('Bad 1:2:3:4:5:6:7:8:9 and 1::2::3'), 'Bad 1:2:3:4:5:6:7:8:9 and 1::2::3');
  assert.equal(redact('Not an address: ::'), 'Not an address: ::');
  assert.equal(redact('Price 12.50:: total'), 'Price 12.50:: total');
});

test('IPv4 redaction is unchanged', () => {
  assert.equal(redact('From 203.0.113.42 and 999.1.1.1'), 'From [IP] and 999.1.1.1');
});

// --- Issue #8: false-positive cases for phone vs order numbers ---

test('order, invoice and tracking numbers that look numeric are not phones', () => {
  // Number-like strings that must pass through redact() unchanged: they
  // are order/invoice/tracking numbers, dates or quantities, not phone
  // numbers. All values here are clearly fake.
  assert.equal(redact('Order #12345 shipped today'), 'Order #12345 shipped today');
  assert.equal(redact('Tracking 1Z999AA10123456784 in transit'), 'Tracking 1Z999AA10123456784 in transit');
  assert.equal(redact('Tracking 12345678901234567890 delivered'), 'Tracking 12345678901234567890 delivered');
  assert.equal(redact('Order 9876543210987654 processed'), 'Order 9876543210987654 processed');
  assert.equal(redact('Ticket TKT-0042 assigned'), 'Ticket TKT-0042 assigned');
  assert.equal(redact('Serial AB12-CD34-EF56 registered'), 'Serial AB12-CD34-EF56 registered');
  assert.equal(redact('Delivery date 2026-11-28'), 'Delivery date 2026-11-28');
  assert.equal(redact('Invoice dated 2026/11/28'), 'Invoice dated 2026/11/28');
  assert.equal(redact('Qty 12-24 units in stock'), 'Qty 12-24 units in stock');
  assert.equal(redact('SKU 123-456-789 in warehouse'), 'SKU 123-456-789 in warehouse');
  assert.equal(redact('PO 20261128 received'), 'PO 20261128 received');
  assert.equal(redact('Code 123 456 logged'), 'Code 123 456 logged');
  // A real phone number still redacts, so the new cases pin the boundary.
  assert.equal(redact('Call 555-123-4567'), 'Call [PHONE]');
});

// --- Issue #87: phone pattern redacts dashed non-phone numbers ---

test('dashed year ranges, order and invoice numbers are not phones', () => {
  // Bare 3-4 / 4-4 digit runs are order, invoice, batch or year-range
  // numbers, not phones — they must pass through unchanged.
  assert.equal(redact('Range 2024-2027 sales'), 'Range 2024-2027 sales');
  assert.equal(redact('Order 123-4567 confirmed'), 'Order 123-4567 confirmed');
  assert.equal(redact('Invoice INV-2026-0042 paid'), 'Invoice INV-2026-0042 paid');
  assert.equal(redact('Batch 1234-5678 packed'), 'Batch 1234-5678 packed');
  // Dashed serial numbers must pass through too: the phone pattern must
  // not start matching in the middle of a digit-and-dash run.
  assert.equal(redact('Serial 9876-5432-1098-7654 on file'), 'Serial 9876-5432-1098-7654 on file');
  assert.equal(redact('Serial 1234-5678-9012 on file'), 'Serial 1234-5678-9012 on file');
  assert.equal(redact('Serial 123456-789012 on file'), 'Serial 123456-789012 on file');
  // A longer dashed run must pass through whole, not redact its first
  // three groups as a phone.
  assert.equal(redact('Ref 555-123-4567-8901 logged'), 'Ref 555-123-4567-8901 logged');
  // Real phone formats still redact, so the new cases pin the boundary.
  assert.equal(redact('Call +1 555-123-4567'), 'Call [PHONE]');
  assert.equal(redact('Call (555) 123-4567'), 'Call [PHONE]');
  assert.equal(redact('Call 555-123-4567'), 'Call [PHONE]');
  assert.equal(redact('Call +91 98765 43210'), 'Call [PHONE]');
  // UK numbers have a 2-digit area code, so they must redact too.
  assert.equal(redact('Call +44 20 7946 0958'), 'Call [PHONE]');
  assert.equal(redact('Call 020 7946 0958'), 'Call [PHONE]');
});

// --- Issue #54: PyPI API tokens (pypi-...) ---

// Obvious placeholder assembled at runtime so no token-shaped literal is
// committed: a long base64url-style body after the `pypi-` prefix.
const pypiToken = () => `pypi-${'A'.repeat(24)}${'b'.repeat(24)}${'9'.repeat(24)}`;

test('redacts a PyPI API token as a token', () => {
  const token = pypiToken();
  assert.equal(redact(`token ${token}`), 'token [TOKEN]');
  const found = findSensitive(`token ${token}`);
  assert.ok(found.some((f) => f.type === 'pypiToken' && f.value === token));
});

test('short pypi- strings stay untouched', () => {
  for (const text of [
    'pypi-',
    'pypi-abc123',
    `pypi-${'a'.repeat(20)}`,
    'see pypi- in the docs',
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['pypiToken'] }), []);
  }
});

test('pypiToken honours pattern filters and labels', () => {
  const token = pypiToken();
  assert.equal(redact(token, { except: ['pypiToken'] }), token);
  assert.equal(redact(token, { only: ['pypiToken'] }), '[TOKEN]');
  assert.equal(redact(token, { labels: { pypiToken: '[PYPI]' } }), '[PYPI]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

// --- Issue #85: Resend API keys (re_...) ---

// Placeholder assembled at runtime so no token-shaped literal is
// committed: `re_` + an 8-character identifier + `_` + a 24-character
// random part, the documented Resend key shape.
const resendToken = () => `re_${'a'.repeat(8)}_${'b'.repeat(24)}`;

test('redacts a Resend API key as an API key', () => {
  const token = resendToken();
  assert.equal(redact(`key ${token}`), 'key [API_KEY]');
  assert.equal(redact(`RESEND_API_KEY=${token}`), 'RESEND_API_KEY=[API_KEY]');
  const found = findSensitive(`key ${token}`);
  assert.ok(found.some((f) => f.type === 'resendApiKey' && f.value === token));
});

test('bare re_ prefix and short re_ strings stay untouched', () => {
  for (const text of [
    're_',
    're_abc',
    're_short',
    `re_${'a'.repeat(8)}`,
    `re_${'a'.repeat(8)}_short`,
    `re_${'a'.repeat(7)}_${'b'.repeat(24)}`,
    `re_${'a'.repeat(8)}_${'b'.repeat(23)}`,
    'see re_ in the docs',
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['resendApiKey'] }), []);
  }
});

test('resendApiKey honours pattern filters and labels', () => {
  const token = resendToken();
  assert.equal(redact(token, { except: ['resendApiKey'] }), token);
  assert.equal(redact(token, { only: ['resendApiKey'] }), '[API_KEY]');
  assert.equal(redact(token, { labels: { resendApiKey: '[RESEND]' } }), '[RESEND]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

// --- Issue #101: OpenRouter API keys (sk-or-v1-...) ---

// Placeholder assembled at runtime so no key-shaped literal is committed:
// `sk-or-v1-` + 64 lowercase hex characters, the documented OpenRouter shape.
const openRouterToken = () => `sk-or-v1-${'a1'.repeat(32)}`;

test('redacts an OpenRouter API key as an API key', () => {
  const token = openRouterToken();
  assert.equal(redact(`key is ${token}`), 'key is [API_KEY]');
  assert.equal(redact(`OPENROUTER_API_KEY=${token}`), 'OPENROUTER_API_KEY=[API_KEY]');
  assert.equal(redact(`{"apiKey":"${token}"}`), '{"apiKey":"[API_KEY]"}');
  const found = findSensitive(`key is ${token}`);
  assert.ok(found.some((f) => f.type === 'openRouterApiKey' && f.value === token));
});

test('short or malformed sk-or-v1- strings stay untouched', () => {
  for (const text of [
    'sk-or-v1-',
    'sk-or-v1-abc',
    'sk-or-v1-...',
    `sk-or-v1-${'a'.repeat(63)}`,
    `sk-or-v1-${'a'.repeat(65)}`,
    `sk-or-v1-${'A1'.repeat(32)}`,
    `sk-or-v2-${'a1'.repeat(32)}`,
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['openRouterApiKey'] }), []);
  }
});

test('openRouterApiKey honours pattern filters and labels', () => {
  const token = openRouterToken();
  assert.equal(redact(token, { except: ['openRouterApiKey'] }), token);
  assert.equal(redact(token, { only: ['openRouterApiKey'] }), '[API_KEY]');
  assert.equal(redact(token, { labels: { openRouterApiKey: '[OPENROUTER]' } }), '[OPENROUTER]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

// --- Issue #53: Linear API keys (lin_api_...) ---

// Placeholder assembled at runtime so no key-shaped literal is
// committed: `lin_api_` + 40 hex characters, the documented Linear key
// shape. 'a' and 'b' are both valid hex digits, so the parts join into a
// well-formed key without writing one out literally.
const linearToken = () => `lin_api_${'a'.repeat(20)}${'b'.repeat(20)}`;

test('redacts a Linear API key as an API key', () => {
  const token = linearToken();
  assert.equal(redact(`key ${token}`), 'key [API_KEY]');
  assert.equal(redact(`LINEAR_API_KEY=${token}`), 'LINEAR_API_KEY=[API_KEY]');
  const found = findSensitive(`key ${token}`);
  assert.ok(found.some((f) => f.type === 'linearApiKey' && f.value === token));
});

test('bare lin_api_ prefix and short lin_api_ strings stay untouched', () => {
  for (const text of [
    'lin_api_',
    'lin_api_abc',
    `lin_api_${'a'.repeat(20)}`,
    `lin_api_${'a'.repeat(39)}`,
    // A 41-character hex body is not a key either (no partial match).
    `lin_api_${'a'.repeat(41)}`,
    // Non-hex characters in the body break the key.
    `lin_api_${'g'.repeat(40)}`,
    `lin_api_${'a'.repeat(20)}${'z'.repeat(20)}`,
    'see lin_api_ in the docs',
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['linearApiKey'] }), []);
  }
});

test('linearApiKey honours pattern filters and labels', () => {
  const token = linearToken();
  assert.equal(redact(token, { except: ['linearApiKey'] }), token);
  assert.equal(redact(token, { only: ['linearApiKey'] }), '[API_KEY]');
  assert.equal(redact(token, { labels: { linearApiKey: '[LINEAR]' } }), '[LINEAR]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

// --- Issue #99: Heroku API tokens (HRKU-...) ---

// Placeholder assembled at runtime so no token-shaped literal is committed:
// `HRKU-` followed by a 60-character base64url body. The body includes `_`
// and `-` so the tests cover the whole documented alphabet.
const herokuBody = () => `${'a'.repeat(20)}_${'B'.repeat(20)}-${'c1'.repeat(9)}`;
const herokuToken = (body = herokuBody()) => `HRKU-${body}`;

test('herokuBody fixture is 60 characters', () => {
  assert.equal(herokuBody().length, 60);
});

test('redacts a Heroku API token as an API key', () => {
  const token = herokuToken();
  assert.equal(redact(token), '[API_KEY]');
  assert.equal(redact(`token ${token} leaked`), 'token [API_KEY] leaked');
  assert.equal(redact(`HEROKU_API_KEY=${token}`), 'HEROKU_API_KEY=[API_KEY]');
  assert.equal(redact(`{"token":"${token}"}`), '{"token":"[API_KEY]"}');
  assert.equal(redact(`(${token}), then`), '([API_KEY]), then');
  assert.equal(redact(`See ${token}.`), 'See [API_KEY].');
  const found = findSensitive(`key ${token}`);
  assert.ok(found.some((f) => f.type === 'herokuApiKey' && f.value === token));
  assert.deepEqual(findSensitive(`key ${token}`, { only: ['herokuApiKey'] }), [
    { type: 'herokuApiKey', value: token, index: 4 },
  ]);
});

test('Heroku tokens whose body starts or ends with _ or - are still redacted', () => {
  for (const body of [`_${'a'.repeat(59)}`, `-${'a'.repeat(59)}`, `${'a'.repeat(59)}_`, `${'a'.repeat(59)}-`]) {
    assert.equal(body.length, 60);
    assert.equal(redact(`token ${herokuToken(body)}`), 'token [API_KEY]');
  }
});

test('Heroku Bearer tokens are redacted by the authorization header rule first', () => {
  const token = herokuToken();
  assert.equal(redact(`Authorization: Bearer ${token}`), 'Authorization: Bearer [TOKEN]');
  assert.equal(
    redact(`Authorization: Bearer ${token}`, { except: ['authHeader'] }),
    'Authorization: Bearer [API_KEY]',
  );
  assert.equal(
    redact(`Authorization: Bearer ${token}`, { only: ['herokuApiKey'] }),
    'Authorization: Bearer [API_KEY]',
  );
});

test('Heroku near misses, placeholders and bare UUIDs stay untouched', () => {
  const uuid = '01234567-89ab-cdef-0123-456789abcdef';
  for (const text of [
    'HRKU-',
    'HRKU-abc',
    'HRKU-...',
    'Heroku tokens start with HRKU- and are 65 characters long',
    herokuToken('a'.repeat(59)),
    herokuToken('a'.repeat(61)),
    // A trailing `-` or `_` is part of the base64url body, so a 61st
    // character of either kind makes the run longer than a token.
    herokuToken(`${'a'.repeat(60)}-`),
    herokuToken(`${'a'.repeat(60)}_`),
    herokuToken(`${'a'.repeat(60)}-${'a'.repeat(60)}`),
    // Characters outside the alphabet end the run, leaving only a short body.
    herokuToken(`${'a'.repeat(30)}!${'a'.repeat(29)}`),
    herokuToken(`${'a'.repeat(30)}.${'a'.repeat(29)}`),
    // Wrong or lowercase prefix, or a prefix glued to a longer word.
    `hrku-${herokuBody()}`,
    `HRKU_${herokuBody()}`,
    `HRKU${herokuBody()}`,
    `xHRKU-${herokuBody()}`,
    `_HRKU-${herokuBody()}`,
    `-HRKU-${herokuBody()}`,
    // Bare UUIDs and the HRKU-+UUID shape are not covered.
    uuid,
    `HEROKU_API_KEY ${uuid}`,
    `HRKU-${uuid}`,
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['herokuApiKey'] }), []);
  }
});

test('two Heroku tokens in one line are each redacted', () => {
  const a = herokuToken();
  const b = herokuToken('c'.repeat(60));
  assert.equal(redact(`${a} ${b}`), '[API_KEY] [API_KEY]');
  assert.equal(redact(`${a},${b}`), '[API_KEY],[API_KEY]');
});

test('herokuApiKey honours pattern filters and labels', () => {
  const token = herokuToken();
  assert.equal(redact(token, { except: ['herokuApiKey'] }), token);
  assert.equal(redact(token, { only: ['herokuApiKey'] }), '[API_KEY]');
  assert.equal(redact(token, { labels: { herokuApiKey: '[HEROKU]' } }), '[HEROKU]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
  assert.equal(redact(token, { only: ['email'] }), token);
});

// --- Issue #51: Mapbox secret tokens (sk.eyJ...) ---

// Placeholders assembled at runtime so no token-shaped literal is
// committed: a JWT-shaped body built from repeated base64url characters.
// 'a', 'b' and 'c' are all valid base64url, so the parts join into a
// well-formed token without writing one out literally. Public Mapbox
// tokens use the same shape with a `pk.` prefix instead.
const mapboxSecretToken = () =>
  `sk.eyJ${'a'.repeat(10)}.eyJ${'b'.repeat(10)}.${'c'.repeat(10)}`;
const mapboxPublicToken = () =>
  `pk.eyJ${'a'.repeat(10)}.eyJ${'b'.repeat(10)}.${'c'.repeat(10)}`;

test('redacts a Mapbox secret token as an API key', () => {
  const token = mapboxSecretToken();
  assert.equal(redact(`token ${token}`), 'token [API_KEY]');
  assert.equal(redact(`MAPBOX_TOKEN=${token}`), 'MAPBOX_TOKEN=[API_KEY]');
  const found = findSensitive(`token ${token}`);
  assert.ok(found.some((f) => f.type === 'mapboxSecretToken' && f.value === token));
  // The JWT-shaped tail is not double-reported as a plain JWT.
  assert.ok(!found.some((f) => f.type === 'jwt'));
});

test('Mapbox public tokens stay untouched', () => {
  const token = mapboxPublicToken();
  assert.equal(redact(`token ${token}`), `token ${token}`);
  assert.deepEqual(findSensitive(`token ${token}`), []);
  // A public token next to a secret one: only the secret redacts.
  const secret = mapboxSecretToken();
  assert.equal(
    redact(`public ${token} secret ${secret}`),
    `public ${token} secret [API_KEY]`,
  );
});

test('Mapbox placeholders and short sk. strings stay untouched', () => {
  for (const text of [
    'sk.eyJ...',
    'sk.eyJ',
    'sk.abc',
    'sk.',
    `sk.eyJ${'a'.repeat(10)}`,
    `sk.eyJ${'a'.repeat(10)}.eyJ${'b'.repeat(10)}`,
    'see sk.eyJ... in the docs',
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['mapboxSecretToken'] }), []);
  }
});

// --- Issue #19: Google API keys (AIza...) ---

// Placeholder assembled at runtime so no key-shaped literal is committed:
// the literal `AIza` prefix followed by 35 base64url characters.
const googleApiKey = () => `AIza${'a'.repeat(33)}_-`;

test('redacts a Google API key as an API key', () => {
  const key = googleApiKey();
  assert.equal(redact(key), '[API_KEY]');
  assert.equal(redact(`key ${key} leaked`), 'key [API_KEY] leaked');
  assert.equal(redact(`GOOGLE_API_KEY=${key}`), 'GOOGLE_API_KEY=[API_KEY]');
  // Google APIs take the key as a `?key=` query parameter, so URLs are the
  // most common place it leaks.
  assert.equal(
    redact(`https://maps.googleapis.com/maps/api/js?key=${key}&callback=init`),
    'https://maps.googleapis.com/maps/api/js?key=[API_KEY]&callback=init',
  );
  assert.equal(redact(`${key} and ${key}`), '[API_KEY] and [API_KEY]');
  const found = findSensitive(`key ${key}`);
  assert.ok(found.some((f) => f.type === 'googleApiKey' && f.value === key));
});

test('googleApiKey honours pattern filters and labels', () => {
  const key = googleApiKey();
  assert.equal(redact(key, { except: ['googleApiKey'] }), key);
  assert.equal(redact(key, { only: ['googleApiKey'] }), '[API_KEY]');
  assert.equal(redact(key, { labels: { googleApiKey: '[GOOGLE]' } }), '[GOOGLE]');
  assert.equal(redact(key, { keepLabels: false, replacement: '***' }), '***');
});

test('short AIza strings and placeholders stay untouched', () => {
  for (const text of [
    'AIza',
    'AIza...',
    'see AIza... in the docs',
    `AIza${'a'.repeat(34)}`, // one character short
    `xAIza${'a'.repeat(35)}`, // prefix inside a longer word
    `AIza${'a'.repeat(36)}`, // one character too long
  ]) {
    assert.equal(redact(text, { only: ['googleApiKey'] }), text);
    assert.deepEqual(findSensitive(text, { only: ['googleApiKey'] }), []);
  }
});

// --- Issue #48: Bitbucket access tokens (ATBB...) ---

// Placeholder assembled at runtime so no key-shaped literal is committed:
// the literal `ATBB` prefix followed by a long base64 body.
const bitbucketAccessToken = () => 'ATBB' + 'x'.repeat(30);

test('redacts a Bitbucket access token as an API key', () => {
  const token = bitbucketAccessToken();
  assert.equal(redact(token), '[API_KEY]');
  assert.equal(redact(`token ${token} leaked`), 'token [API_KEY] leaked');
  assert.equal(redact(`${token} and ${token}`), '[API_KEY] and [API_KEY]');
  // The documented minimum body (28 characters) redacts too.
  assert.equal(redact('ATBB' + 'x'.repeat(28)), '[API_KEY]');
  const found = findSensitive(`token ${token}`);
  assert.ok(found.some((f) => f.type === 'bitbucketAccessToken' && f.value === token));
});

test('bitbucketAccessToken honours pattern filters and labels', () => {
  const token = bitbucketAccessToken();
  assert.equal(redact(token, { except: ['bitbucketAccessToken'] }), token);
  assert.equal(redact(token, { only: ['bitbucketAccessToken'] }), '[API_KEY]');
  assert.equal(redact(token, { labels: { bitbucketAccessToken: '[BITBUCKET]' } }), '[BITBUCKET]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

test('short ATBB strings and placeholders stay untouched', () => {
  for (const text of [
    'ATBB',
    'ATBB...',
    'see ATBB... in the docs',
    `ATBB${'x'.repeat(27)}`, // one character short of the minimum body
    `xATBB${'x'.repeat(30)}`, // prefix inside a longer word
  ]) {
    assert.equal(redact(text, { only: ['bitbucketAccessToken'] }), text);
    assert.deepEqual(findSensitive(text, { only: ['bitbucketAccessToken'] }), []);
  }
});

// --- Issue #43: SendGrid API keys (SG....) ---

// Placeholder assembled at runtime so no key-shaped literal is
// committed: `SG.` + a 22-character base64url segment + `.` + a
// 43-character base64url segment, the documented SendGrid key shape.
// 'A' and 'B' are both valid base64url characters, so the parts join
// into a well-formed key without writing one out literally.
const sendgridToken = () => 'SG.' + 'A'.repeat(22) + '.' + 'B'.repeat(43);

test('redacts a SendGrid API key as an API key', () => {
  const token = sendgridToken();
  assert.equal(redact(token), '[API_KEY]');
  assert.equal(redact(`key ${token} leaked`), 'key [API_KEY] leaked');
  assert.equal(redact(`SENDGRID_API_KEY=${token}`), 'SENDGRID_API_KEY=[API_KEY]');
  const found = findSensitive(`key ${token}`);
  assert.ok(found.some((f) => f.type === 'sendgridApiKey' && f.value === token));
});

test('sendgridApiKey honours pattern filters and labels', () => {
  const token = sendgridToken();
  assert.equal(redact(token, { except: ['sendgridApiKey'] }), token);
  assert.equal(redact(token, { only: ['sendgridApiKey'] }), '[API_KEY]');
  assert.equal(redact(token, { labels: { sendgridApiKey: '[SENDGRID]' } }), '[SENDGRID]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

test('bare SG. mentions and wrong-length SG. strings stay untouched', () => {
  for (const text of [
    'SG.',
    'see SG. in the docs',
    'SG.example.com',
    `SG.${'A'.repeat(21)}.${'B'.repeat(43)}`, // first segment one short
    `SG.${'A'.repeat(22)}.${'B'.repeat(42)}`, // second segment one short
    `SG.${'A'.repeat(22)}.${'B'.repeat(44)}`, // second segment one long
    `SG.${'A'.repeat(23)}.${'B'.repeat(43)}`, // first segment one long
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['sendgridApiKey'] }), []);
  }
});

// --- Issue #45: Twilio API keys (SK + 32 hex) ---

// Placeholders assembled at runtime so no key-shaped literal is
// committed: `SK` + 32 lowercase hex characters, the documented
// Twilio API key shape, and `AC` + 32 lowercase hex characters, the
// Twilio Account SID shape. 'a' is a valid hex character, so the
// parts join into well-formed values without writing one out
// literally. An Account SID is an identifier, not a secret, and
// must stay readable.
const twilioApiKey = () => 'SK' + 'a'.repeat(32);
const twilioAccountSid = () => 'AC' + 'a'.repeat(32);

test('redacts a Twilio API key as an API key', () => {
  const key = twilioApiKey();
  assert.equal(redact(key), '[API_KEY]');
  assert.equal(redact(`key ${key} leaked`), 'key [API_KEY] leaked');
  assert.equal(redact(`TWILIO_API_KEY=${key}`), 'TWILIO_API_KEY=[API_KEY]');
  const found = findSensitive(`key ${key}`);
  assert.ok(found.some((f) => f.type === 'twilioApiKey' && f.value === key));
});

test('twilioApiKey honours pattern filters and labels', () => {
  const key = twilioApiKey();
  assert.equal(redact(key, { except: ['twilioApiKey'] }), key);
  assert.equal(redact(key, { only: ['twilioApiKey'] }), '[API_KEY]');
  assert.equal(redact(key, { labels: { twilioApiKey: '[TWILIO]' } }), '[TWILIO]');
  assert.equal(redact(key, { keepLabels: false, replacement: '***' }), '***');
});

test('a Twilio Account SID stays readable', () => {
  const sid = twilioAccountSid();
  assert.equal(redact(sid), sid);
  assert.equal(redact(`account ${sid} here`), `account ${sid} here`);
  assert.deepEqual(findSensitive(sid, { only: ['twilioApiKey'] }), []);
  assert.deepEqual(findSensitive(sid), []);
});

test('bare SK mentions and wrong-shape SK strings stay untouched', () => {
  for (const text of [
    'SK',
    'see SK in the docs',
    'SK' + 'a'.repeat(31), // one short
    'SK' + 'a'.repeat(33), // one long
    'SK' + 'a'.repeat(31) + 'g', // non-hex character
    'SK' + 'A'.repeat(32), // uppercase hex is not a Twilio key
    'SK' + 'a'.repeat(32) + 'b', // trailing hex makes it longer than 32
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['twilioApiKey'] }), []);
  }
});

// --- Issue #42: Telegram bot tokens (<bot-id>:<35-char secret>) ---

// Placeholder assembled at runtime so no token-shaped literal is
// committed: an 8-10 digit bot ID, a colon, and a 35-character
// base64url secret, the documented Telegram bot token shape. '1' and
// 'A' are valid in their positions, so the parts join into a
// well-formed token without writing one out literally.
const telegramBotToken = (idLength = 9) => '1'.repeat(idLength) + ':' + 'A'.repeat(35);

test('redacts a Telegram bot token as an API key', () => {
  const token = telegramBotToken();
  assert.equal(redact(token), '[API_KEY]');
  assert.equal(redact(`bot ${token} leaked`), 'bot [API_KEY] leaked');
  assert.equal(redact(`TELEGRAM_BOT_TOKEN=${token}`), 'TELEGRAM_BOT_TOKEN=[API_KEY]');
  // The glued form in Telegram API URLs redacts too, keeping the URL shape.
  assert.equal(redact(`https://api.telegram.org/bot${token}/getMe`), 'https://api.telegram.org/bot[API_KEY]/getMe');
  // The bot ID may be 8, 9 or 10 digits long.
  assert.equal(redact(telegramBotToken(8)), '[API_KEY]');
  assert.equal(redact(telegramBotToken(10)), '[API_KEY]');
  const found = findSensitive(`bot ${token}`);
  assert.ok(found.some((f) => f.type === 'telegramBotToken' && f.value === token));
});

test('telegramBotToken honours pattern filters and labels', () => {
  const token = telegramBotToken();
  assert.equal(redact(token, { except: ['telegramBotToken'] }), token);
  assert.equal(redact(token, { only: ['telegramBotToken'] }), '[API_KEY]');
  assert.equal(redact(token, { labels: { telegramBotToken: '[TELEGRAM]' } }), '[TELEGRAM]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

test('times, ratios and wrong-shape Telegram tokens stay untouched', () => {
  for (const text of [
    'meet at 12:30',
    'the ratio is 3:5',
    '1'.repeat(7) + ':' + 'A'.repeat(35), // bot ID one short
    '1'.repeat(11) + ':' + 'A'.repeat(35), // bot ID one long
    '1'.repeat(9) + ':' + 'A'.repeat(34), // secret one short
    '1'.repeat(9) + ':' + 'A'.repeat(36), // secret one long
    '1'.repeat(9) + ':' + 'A'.repeat(34) + '!', // non-base64url character
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['telegramBotToken'] }), []);
  }
});

// --- Issue #41: Discord bot tokens (<24-28 chars>.<6 chars>.<27-34 chars>) ---

// Placeholder assembled at runtime so no token-shaped literal is
// committed: a 24-28 character bot user ID segment, a 6-character
// timestamp segment and a 27-34 character HMAC segment, the
// documented Discord bot token shape. 'A', 'B' and 'C' are all valid
// base64url characters, so the parts join into a well-formed token
// without writing one out literally.
const discordBotToken = (firstLength = 24, thirdLength = 27) =>
  'A'.repeat(firstLength) + '.' + 'B'.repeat(6) + '.' + 'C'.repeat(thirdLength);

test('redacts a Discord bot token as an API key', () => {
  const token = discordBotToken();
  assert.equal(redact(token), '[API_KEY]');
  assert.equal(redact(`bot ${token} leaked`), 'bot [API_KEY] leaked');
  assert.equal(redact(`DISCORD_BOT_TOKEN=${token}`), 'DISCORD_BOT_TOKEN=[API_KEY]');
  // The segments may be 24-28, 6 and 27-34 characters long.
  assert.equal(redact(discordBotToken(28, 34)), '[API_KEY]');
  assert.equal(redact(discordBotToken(26, 30)), '[API_KEY]');
  const found = findSensitive(`bot ${token}`);
  assert.ok(found.some((f) => f.type === 'discordBotToken' && f.value === token));
});

test('discordBotToken honours pattern filters and labels', () => {
  const token = discordBotToken();
  assert.equal(redact(token, { except: ['discordBotToken'] }), token);
  assert.equal(redact(token, { only: ['discordBotToken'] }), '[API_KEY]');
  assert.equal(redact(token, { labels: { discordBotToken: '[DISCORD]' } }), '[DISCORD]');
  assert.equal(redact(token, { keepLabels: false, replacement: '***' }), '***');
});

test('version numbers, file names, hostnames and wrong-shape Discord tokens stay untouched', () => {
  for (const text of [
    'version 1.2.3',
    'archive.tar.gz',
    'see www.example.com for details',
    'api.discord.com',
    discordBotToken(23, 27), // first segment one short
    discordBotToken(29, 27), // first segment one long
    discordBotToken(24, 26), // third segment one short
    discordBotToken(24, 35), // third segment one long
    'A'.repeat(24) + '.' + 'B'.repeat(5) + '.' + 'C'.repeat(27), // middle segment one short
    'A'.repeat(24) + '.' + 'B'.repeat(7) + '.' + 'C'.repeat(27), // middle segment one long
    'A'.repeat(24) + '.' + 'B'.repeat(6) + '.' + 'C'.repeat(34) + 'D', // third segment one long, glued on
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['discordBotToken'] }), []);
  }
});

// --- Issue #105: PlanetScale service tokens (pscale_tkn_ + 32-64 chars) ---

test('redacts PlanetScale service tokens and keeps near misses', () => {
  const token32 = 'pscale_tkn_' + 'A1_=.'.repeat(6) + 'ab';
  const token64 = 'pscale_tkn_' + 'A'.repeat(63) + '-';
  assert.equal(redact(token32), '[TOKEN]');
  assert.equal(redact(token64), '[TOKEN]');
  assert.equal(redact(`PlanetScale token ${token32} leaked`), 'PlanetScale token [TOKEN] leaked');
  assert.equal(redact(`PLANETSCALE_TOKEN=${token32}`), 'PLANETSCALE_TOKEN=[TOKEN]');

  assert.equal(redact(token32, { except: ['planetscaleServiceToken'] }), token32);
  assert.equal(redact(token32, { only: ['planetscaleServiceToken'] }), '[TOKEN]');
  assert.equal(
    redact(token32, { labels: { planetscaleServiceToken: '[PSCALE]' } }),
    '[PSCALE]',
  );

  for (const text of [
    'PlanetScale service tokens start with pscale_tkn_...',
    'pscale_tkn_' + 'A'.repeat(31),
    'pscale_tkn_' + 'A'.repeat(65),
    'pscale_oauth_' + 'A'.repeat(32),
    'pscale_pw_' + 'A'.repeat(32),
    'my_' + token32,
  ]) {
    assert.equal(redact(text), text);
    assert.deepEqual(findSensitive(text, { only: ['planetscaleServiceToken'] }), []);
  }
});
