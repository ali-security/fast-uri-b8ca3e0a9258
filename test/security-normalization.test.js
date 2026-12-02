'use strict'

const test = require('tape')
const fastURI = require('..')

test('parse preserves reserved path escapes as data', (t) => {
  const components = fastURI.parse('http://example.com/a%2Fb/public/%2e%2e/admin')

  t.equal(components.path, '/a%2Fb/public/%2E%2E/admin')
  t.end()
})

test('normalize preserves percent-encoded path separators and dot segments', (t) => {
  t.equal(
    fastURI.normalize('http://example.com/public/%2e%2e/admin'),
    'http://example.com/public/%2E%2E/admin'
  )

  t.equal(
    fastURI.normalize('http://example.com/a%2Fb'),
    'http://example.com/a%2Fb'
  )

  t.end()
})

test('equal does not treat reserved path escapes as live path syntax', (t) => {
  t.equal(
    fastURI.equal('http://example.com/public/%2e%2e/admin', 'http://example.com/admin', {}),
    false
  )

  t.equal(
    fastURI.equal('http://example.com/a%2Fb', 'http://example.com/a/b', {}),
    false
  )

  t.end()
})

test('resolve does not escape the base prefix through encoded dot segments', (t) => {
  t.equal(
    fastURI.resolve('http://example.com/public/index.html', '%2e%2e/admin'),
    'http://example.com/public/%2E%2E/admin'
  )

  t.equal(
    fastURI.resolve('http://example.com/public/index.html', '%2e%2e%2fadmin'),
    'http://example.com/public/%2E%2E%2Fadmin'
  )

  t.equal(
    fastURI.resolve('http://example.com/public/', 'a%2Fb'),
    'http://example.com/public/a%2Fb'
  )

  t.end()
})

test('normalize keeps encoded escapes intact instead of double escaping them', (t) => {
  // %25 is an escaped percent sign and must survive a normalize round-trip
  t.equal(
    fastURI.normalize('http://example.com/a%25b'),
    'http://example.com/a%25b'
  )

  // unreserved characters are still decoded, and escapes are upper-cased
  t.equal(
    fastURI.normalize('http://example.com/%63%2fd'),
    'http://example.com/c%2Fd'
  )

  t.end()
})

test('serialize does not decode reserved path escapes into live path syntax', (t) => {
  const traversal = { scheme: 'http', host: 'example.com', path: '/public/%2e%2e/admin' }
  const separator = { scheme: 'http', host: 'example.com', path: '/a%2Fb' }

  t.equal(fastURI.serialize(traversal), 'http://example.com/public/%2E%2E/admin')
  t.equal(fastURI.serialize(traversal, { skipEscape: true }), 'http://example.com/public/%2E%2E/admin')
  t.equal(fastURI.serialize(separator), 'http://example.com/a%2Fb')
  t.equal(fastURI.serialize(separator, { skipEscape: true }), 'http://example.com/a%2Fb')

  t.end()
})

test('equal does not decode reserved path escapes in components or double-encoded input', (t) => {
  const traversal = { scheme: 'http', host: 'example.com', path: '/public/%2e%2e/admin' }

  t.equal(fastURI.equal(traversal, 'http://example.com/admin'), false)
  t.equal(fastURI.equal('http://example.com/admin', traversal), false)
  t.equal(traversal.path, '/public/%2e%2e/admin', 'equal leaves the component unchanged')

  t.equal(
    fastURI.equal({ scheme: 'http', host: 'example.com', path: '/a%2Fb' }, 'http://example.com/a/b'),
    false
  )

  t.equal(
    fastURI.equal('http://example.com/public/%252e%252e/admin', 'http://example.com/admin'),
    false
  )

  t.end()
})

test('hostname normalization never decodes an escape more than once', (t) => {
  const encodedLocalhost = 'http://%256c%256f%2563%2561%256c%2568%256f%2573%2574/'
  const encodedLoopback = '//127%252e0%252e0%252e1/private'
  const encodedMetadataAddress = '//169%252E254%252E169%252E254/latest/meta-data/'

  t.equal(fastURI.normalize(encodedLocalhost), encodedLocalhost, 'nested hostname letters remain encoded')
  t.equal(fastURI.normalize(encodedLoopback), encodedLoopback, 'nested IPv4 dots remain encoded')
  t.equal(
    fastURI.resolve('https://safe.example/', encodedLoopback),
    'https://127%252e0%252e0%252e1/private',
    'resolve does not turn nested dots into a loopback address'
  )
  t.equal(
    fastURI.resolve('https://allowed.com/api/v1/', encodedMetadataAddress),
    'https://169%252e254%252e169%252e254/latest/meta-data/',
    'resolve does not turn nested dots into a metadata address'
  )
  t.equal(
    fastURI.normalize('http://allowed.com%255Cevil.com/'),
    'http://allowed.com%255Cevil.com/',
    'normalize does not activate a nested backslash'
  )
  t.equal(
    fastURI.serialize({ scheme: 'http', host: '%256cocalhost', path: '/' }),
    'http://%256cocalhost/',
    'component serialization preserves an encoded percent sign'
  )
  t.equal(
    fastURI.equal(encodedLocalhost, 'http://localhost/', {}),
    false,
    'nested escapes do not compare equal to their twice-decoded target'
  )
  t.end()
})

test('hostname normalization decodes only current unreserved escapes', (t) => {
  t.equal(fastURI.normalize('x://%6cocalhost/'), 'x://localhost/', 'a current unreserved escape is decoded')
  t.equal(fastURI.normalize('x://%256cocalhost/'), 'x://%256cocalhost/', 'an encoded percent is preserved')
  t.equal(fastURI.normalize('x://host%2540evil/'), 'x://host%2540evil/', 'a nested authority delimiter stays inert')
  t.equal(fastURI.normalize('x://%2525/'), 'x://%2525/', 'nested encoded percent signs stay encoded')
  t.end()
})

test('host conversion failures are not treated as comparable URLs', (t) => {
  const malformedHost = 'http://trusted.test%2540evil.test/'

  t.equal(fastURI.normalize(malformedHost), malformedHost, 'normalization preserves the failing input')
  t.equal(fastURI.equal(malformedHost, malformedHost, {}), false, 'equal rejects a failed host conversion')
  t.throws(
    () => fastURI.resolve(malformedHost, 'child', { domainHost: true }),
    /Host's domain name can not be converted to ASCII/,
    'resolve propagates a host conversion failure'
  )
  t.equal(
    fastURI.equal('http://evil.com%2F.allowed.com/', 'http://evil.com%2f.allowed.com/'),
    false,
    'an encoded delimiter the WHATWG host parser rejects is not comparable'
  )
  t.end()
})

test('scheme-relative hostname normalization folds decoded ASCII case', (t) => {
  const encodedHost = '//%41.com'
  const normalizedHost = fastURI.normalize(encodedHost)
  const encodedMetadata = '//%4Detadata.internal/private'
  const literalMetadata = '//metadata.internal/private'

  t.equal(fastURI.parse(encodedHost).host, 'a.com', 'parse folds an encoded uppercase host letter')
  t.equal(normalizedHost, '//a.com', 'normalize emits a lowercase host')
  t.equal(fastURI.normalize(normalizedHost), normalizedHost, 'host normalization is idempotent')
  t.equal(fastURI.equal(encodedHost, '//a.com'), true, 'encoded and literal host spellings compare equal')
  t.equal(fastURI.equal(encodedMetadata, literalMetadata), true, 'encoded metadata host compares equal')
  t.equal(
    fastURI.resolve('x://trusted.example/', encodedMetadata),
    fastURI.resolve('x://trusted.example/', literalMetadata),
    'encoded and literal metadata hosts resolve identically'
  )
  t.equal(
    fastURI.normalize('//example.com%2fpath'),
    '//example.com%2Fpath',
    'reserved host escapes remain encoded with uppercase hex'
  )
  t.equal(fastURI.normalize('//%2541.com'), '//%2541.com', 'nested host escapes are not decoded twice')
  // `equal()` lowercases both sides before comparing, so case sensitivity of the
  // other components is asserted through `normalize()`, which preserves case.
  t.equal(fastURI.normalize('//User@%41.com/path'), '//User@a.com/path', 'userinfo remains case-sensitive')
  t.equal(fastURI.normalize('//%41.com/Path'), '//a.com/Path', 'path remains case-sensitive')
  t.equal(fastURI.normalize('//%41.com/?Token=Value'), '//a.com/?Token=Value', 'query remains case-sensitive')
  t.end()
})

test('host normalization applies to schemes that skip path normalization', (t) => {
  const encodedHost = 'mailto://%41.com'
  const literalHost = 'mailto://a.com'

  t.equal(fastURI.parse(encodedHost).host, fastURI.parse(literalHost).host, 'parse results have consistent hosts')
  t.equal(fastURI.normalize(encodedHost), fastURI.normalize(literalHost), 'normalize results are consistent')
  t.equal(fastURI.equal(encodedHost, literalHost), true, 'encoded and literal hosts compare equal')
  // `urn` is the registered skipNormalize handler in this version, so it probes
  // that host normalization now runs outside the skipNormalize guard.
  t.equal(fastURI.parse('urn://%41.com').host, 'a.com', 'skipNormalize schemes still fold the host')
  t.end()
})
