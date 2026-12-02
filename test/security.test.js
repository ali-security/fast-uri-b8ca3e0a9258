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
