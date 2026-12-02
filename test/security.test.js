'use strict'

const test = require('tape')
const fastURI = require('..')

test('parse rejects a literal backslash in the authority as malformed (RFC 3986)', (t) => {
  // Regression for the host-confusion bypass: a literal "\" is invalid RFC 3986
  // syntax and must be flagged malformed, not silently rewritten. Otherwise "\"
  // acts as a host delimiter here while Node's native URL parses a different
  // host, defeating a host-based SSRF/redirect/origin allowlist.
  const cases = [
    'http://evil.com\\@allowed.com',
    'https://169.254.169.254\\@trusted.example.com',
    'http://127.0.0.1\\@public.example.com',
    'https://attacker.com\\@api.internal',
    'http://a\\@b',
    'ws://evil.com\\@allowed.com/chat',
    'wss://evil.com\\@allowed.com/chat',
    'http://evil.com\\%40allowed.com',
    '//evil.com\\@allowed.com'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.equal(
      fastURI.parse(input).error,
      'URI authority must not contain a literal backslash.',
      input
    )
  })
})

test('normalize does not canonicalize a literal-backslash URI into a different valid URL', (t) => {
  const cases = [
    'http://evil.com\\@allowed.com',
    'https://attacker.com\\@api.internal'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.equal(fastURI.normalize(input), input, input)
  })
})

test('parse leaves percent-encoded %5C untouched as encoded data (not rejected)', (t) => {
  // Only the literal "\" byte is rejected; %5C stays valid encoded data and
  // does not diverge from the native URL parser, so it must not be flagged.
  const input = 'http://evil.com%5C@allowed.com'
  const parsed = fastURI.parse(input)

  t.plan(2)
  t.notOk(parsed.error, '%5C is valid encoded data, not malformed')
  t.equal(parsed.host, new URL(input).hostname, '%5C host matches native URL (no divergence)')
})

test('parse does not reject a literal backslash in the query or fragment', (t) => {
  // The rejection is scoped to the authority/path (the host-confusion surface);
  // a backslash after "?"/"#" is normalized as encoded data as before.
  const parsed = fastURI.parse('http://host.example.com/?x=\\y#z\\w')

  t.plan(2)
  t.notOk(parsed.error, 'backslash in query/fragment does not mark the URI malformed')
  t.equal(parsed.host, 'host.example.com', 'host parsed normally')
})

test('equal rejects a URI whose authority contains a literal backslash', (t) => {
  // equal() must not re-serialize a URI parse() flags as malformed and compare
  // the result: the literal "\" form would otherwise equal its %5C-encoded
  // (valid, different-host) counterpart, defeating an origin allowlist.
  const pairs = [
    ['http://evil.com\\@allowed.com', 'http://evil.com%5C@allowed.com'],
    ['http://evil.com%5C@allowed.com', 'http://evil.com\\@allowed.com'],
    ['https://attacker.com\\@api.internal/x', 'https://attacker.com%5C@api.internal/x'],
    ['ws://evil.com\\@allowed.com/p', 'ws://evil.com%5C@allowed.com/p'],
    ['wss://evil.com\\@allowed.com/p', 'wss://evil.com%5c@allowed.com/p'],
    ['//evil.com\\@allowed.com/p', '//evil.com%5C@allowed.com/p'],
    ['http://evil.com\\@allowed.com', 'http://evil.com\\@allowed.com']
  ]

  t.plan(pairs.length)

  pairs.forEach(([a, b]) => {
    t.equal(fastURI.equal(a, b), false, `${a} vs ${b}`)
  })
})

test('parse rejects a malformed authority introducer (\\\\, /\\, \\/) in place of //', (t) => {
  // Regression: "\\", "/\\", "\\/" after the scheme colon are not valid authority
  // introducers. Node's URL treats "\\" as interchangeable with "/" on special
  // schemes, so "http:\\\\evil.com/path" would be parsed as host "evil.com" by
  // Node, but fast-uri must reject it as malformed to prevent SSRF/redirect bypass.
  const cases = [
    'http:\\\\evil.com/path',
    'http:/\\evil.com/path',
    'http:\\/evil.com/path',
    'ws:\\\\evil.com/chat',
    'wss:\\\\evil.com/chat',
    'ftp:\\\\evil.com/',
    '\\\\evil.com/path'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.equal(
      fastURI.parse(input).error,
      'URI authority must not contain a literal backslash.',
      input
    )
  })
})

test('normalize does not canonicalize a malformed-authority-introducer URI', (t) => {
  const cases = [
    'http:\\\\evil.com/path',
    'http:/\\evil.com/path'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    t.equal(fastURI.normalize(input), input, input)
  })
})

test('equal returns false for malformed-authority-introducer URIs', (t) => {
  const pairs = [
    ['http:\\\\evil.com/path', 'http://evil.com/path'],
    ['http:/\\evil.com/path', 'http://evil.com/path']
  ]

  t.plan(pairs.length)

  pairs.forEach(([left, right]) => {
    t.equal(fastURI.equal(left, right), false, `${left} != ${right}`)
  })
})

test('resolve throws on malformed authority introducer', (t) => {
  // resolve() returns a plain string with no error field, so the only safe
  // behavior is to throw when either component has a malformed authority.
  const pairs = [
    ['https://allowed.com/', '\\\\evil.com/path'],
    ['\\\\evil.com/path', 'https://allowed.com/'],
    ['https://allowed.com/', 'http:/\\evil.com/path'],
    ['https://allowed.com/', 'http:\\/evil.com/path']
  ]

  t.plan(pairs.length)

  pairs.forEach(([base, rel]) => {
    t.throws(
      () => fastURI.resolve(base, rel),
      /URI authority must not contain a literal backslash/,
      `${base} + ${rel}`
    )
  })
})

test('parse rejects a whitespace-split authority introducer (TAB, LF, CR)', (t) => {
  // The WHATWG URL parser removes TAB (U+0009), LF (U+000A) and CR (U+000D) from
  // the input before parsing, so a stripped character wedged into the introducer
  // ("/<TAB>\\", "/<TAB>/", or a leading "<TAB>//") reaches an authority in Node
  // while fast-uri would otherwise fold it into the path. These must be rejected
  // like the adjacent "\\", "/\\", "\\/" forms.
  const cases = [
    { input: '/\t\\evil.com/path', expectedError: 'URI authority must not contain a literal backslash.' },
    { input: '/\t/evil.com/path', expectedError: 'URI authority introducer must not contain whitespace.' },
    { input: '/\n\\evil.com/path', expectedError: 'URI authority must not contain a literal backslash.' },
    { input: '/\r\\evil.com/path', expectedError: 'URI authority must not contain a literal backslash.' },
    { input: '\t//evil.com/path', expectedError: 'URI authority introducer must not contain whitespace.' },
    { input: '\t/\\evil.com/path', expectedError: 'URI authority must not contain a literal backslash.' },
    { input: 'https:/\t/evil.com/path', expectedError: 'URI authority introducer must not contain whitespace.' }
  ]

  t.plan(cases.length)

  cases.forEach(({ input, expectedError }) => {
    t.equal(fastURI.parse(input).error, expectedError, JSON.stringify(input))
  })
})

test('resolve throws on a whitespace-split authority introducer', (t) => {
  const pairs = [
    ['https://allowed.com/', '/\t\\evil.com/path'],
    ['https://allowed.com/', '/\t/evil.com/path'],
    ['https://allowed.com/', '/\n\\evil.com/path'],
    ['/\t/evil.com/path', 'https://allowed.com/']
  ]

  t.plan(pairs.length)

  pairs.forEach(([base, rel]) => {
    t.throws(
      () => fastURI.resolve(base, rel),
      /URI authority (must not contain a literal backslash|introducer must not contain whitespace)/,
      `${JSON.stringify(base)} + ${JSON.stringify(rel)}`
    )
  })
})

test('parse does not reject valid authority introducer patterns', (t) => {
  // No false positives: "//" introducer and scheme-less "//" must be valid.
  const cases = [
    'http://good.com/',
    'https://good.com/',
    'ws://good.com/chat',
    'wss://good.com/chat',
    'ftp://good.com/',
    '//good.com/path',
    '/absolute/path',
    'relative/path'
  ]

  t.plan(cases.length)

  cases.forEach((input) => {
    const parsed = fastURI.parse(input)
    t.notOk(parsed.error, input)
  })
})

test('normalize and equal reject every malformed authority-introducer form', (t) => {
  // Each input reaches an authority (host "evil.com") in the WHATWG URL parser,
  // while fast-uri would fold it into the path. normalize() must not rewrite it
  // into a different URI, and equal() must not match it against the
  // percent-encoded form, which identifies a path, not a host.
  const cases = [
    ['\\\\evil.com/path', '%5C%5Cevil.com/path'],
    ['/\\evil.com/path', '/%5Cevil.com/path'],
    ['\\/evil.com/path', '%5C/evil.com/path'],
    ['/\t/evil.com/path', '/%09/evil.com/path'],
    ['\t//evil.com/path', '%09//evil.com/path'],
    ['/\n\\evil.com/path', '/%0A%5Cevil.com/path'],
    ['https:/\t/evil.com/path', 'https:/%09/evil.com/path']
  ]

  t.plan(cases.length * 4)

  cases.forEach(([input, encoded]) => {
    const label = JSON.stringify(input)
    t.ok(fastURI.parse(input).error, 'parse flags ' + label)
    t.equal(fastURI.normalize(input), input, 'normalize leaves ' + label + ' unchanged')
    t.equal(fastURI.equal(input, encoded), false, label + ' != ' + encoded)
    t.equal(fastURI.equal(encoded, input), false, encoded + ' != ' + label)
  })
})

test('parse does not reject percent-encoded authority-introducer characters', (t) => {
  // %5C and %09 are valid encoded data, not separators: neither fast-uri nor the
  // native URL parser treats them as an authority introducer.
  const cases = [
    '%5C%5Cevil.com/path',
    '/%5Cevil.com/path',
    '%09//evil.com/path',
    '/%09/evil.com/path'
  ]

  t.plan(cases.length * 2)

  cases.forEach((input) => {
    t.notOk(fastURI.parse(input).error, input)
    t.equal(new URL(input, 'https://allowed.com/').hostname, 'allowed.com', 'native URL keeps the base host: ' + input)
  })
})

test('equal does not match a percent-encoded scheme against a URI with an authority', (t) => {
  // "%2f%2fevil.example:/pwn" has no authority: its scheme merely decodes to
  // "//evil.example". Decoding it late used to make it compare equal to a URI
  // whose authority is "evil.example" (origin-allowlist bypass).
  const encoded = '%2f%2fevil.example:/pwn'
  const authority = '//evil.example:/pwn'

  t.plan(4)
  t.equal(fastURI.parse(encoded).host, undefined, 'encoded scheme has no authority')
  t.equal(fastURI.parse(authority).host, 'evil.example', 'decoded form has an authority')
  t.equal(fastURI.equal(encoded, authority), false, encoded + ' != ' + authority)
  t.equal(fastURI.equal(authority, encoded), false, authority + ' != ' + encoded)
})

test('equal fails closed when unescaping reveals a malformed scheme', (t) => {
  // "x%0d%0a%3Ay" is a relative reference with no scheme. Its escapes are
  // data: decoding them must never turn it into the CRLF scheme "x\r\n", so it
  // must not compare equal to the decoded form, and equal must not throw.
  const input = 'x%0d%0a%3Ay'
  const decoded = 'x\r\n:y'

  t.plan(4)
  t.notOk(fastURI.parse(input).error, 'the raw input is a valid relative reference')
  t.doesNotThrow(() => fastURI.equal(input, input), 'equal does not throw')
  t.equal(fastURI.equal(input, decoded), false, 'equal returns false against the decoded scheme')
  t.equal(fastURI.equal(decoded, input), false, 'equal returns false against the encoded reference')
})

test('resolve does not turn a percent-encoded scheme into an authority', (t) => {
  // Decoding "%2f%2f" in the scheme after the authority had been resolved let
  // resolve() emit "//evil.example:/pwn", a reference to host "evil.example".
  t.plan(2)
  t.throws(
    () => fastURI.resolve('https://allowed.example/app/', '%2f%2fevil.example:/pwn'),
    /URI scheme is malformed\./,
    'encoded authority delimiters in the scheme'
  )
  t.throws(
    () => fastURI.resolve('https://allowed.example/app/', '%0d%0aSet-Cookie:%20sid=attacker:/p'),
    /URI scheme is malformed\./,
    'encoded CRLF in the scheme'
  )
})
