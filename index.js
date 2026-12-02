'use strict'

const { normalizeIPv6, removeDotSegments, recomposeAuthority, normalizePercentEncoding, normalizePathEncoding, escapePreservingEscapes, reescapeHostDelimiters, isIPv4, nonSimpleDomain, MALFORMED_PORT_ERROR } = require('./lib/utils')
const { SCHEMES, getSchemeHandler } = require('./lib/schemes')

// RFC 3986 section 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
// The character class is intentionally ASCII-only and case-sensitive: matching
// case-insensitively under /u would also accept the Unicode case-folding
// look-alikes (U+212A KELVIN SIGN, U+017F LATIN SMALL LETTER LONG S).
const VALID_SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*$/u
const MALFORMED_SCHEME_ERROR = 'URI scheme is malformed.'

/**
 * @param {string} scheme
 * @returns {string}
 */
function decodeValidScheme (scheme) {
  const decodedScheme = unescape(String(scheme))
  if (!VALID_SCHEME.test(decodedScheme)) {
    throw new TypeError(MALFORMED_SCHEME_ERROR)
  }
  return decodedScheme
}

/**
 * parse() decodes and validates the scheme up front, and keeps a scheme that
 * does not decode to a valid RFC 3986 scheme verbatim (still encoded, hence
 * still invalid), so re-testing the stored scheme tells whether it was
 * rejected even when an earlier error message masks the scheme error.
 * @param {import('./types/index').URIComponent} parsed
 * @returns {boolean}
 */
function hasMalformedScheme (parsed) {
  return parsed.scheme !== undefined && !VALID_SCHEME.test(parsed.scheme)
}

/**
 * @param {import('./types/index').URIComponent} component
 * @param {import('./types/index').Options} [options]
 * @returns {string|undefined}
 */
function serializeComparableComponent (component, options) {
  // A component carrying a scheme that decodes to something other than a
  // valid scheme has no comparable form: fail closed instead of letting the
  // comparison succeed on a rewritten URI. The same holds for a port that is
  // not made of digits only.
  try {
    return serialize(component, options)
  } catch (e) {
    if (e instanceof TypeError && (e.message === MALFORMED_SCHEME_ERROR || e.message === MALFORMED_PORT_ERROR)) {
      return undefined
    }
    throw e
  }
}

/**
 * @template {import('./types/index').URIComponent|string} T
 * @param {T} uri
 * @param {import('./types/index').Options} [options]
 * @returns {T}
 */
function normalize (uri, options) {
  if (typeof uri === 'string') {
    const parsed = parse(uri, options)
    // A literal backslash in the authority is malformed: return the input
    // unchanged rather than re-serializing it into a different, valid URI.
    // The same holds for a malformed authority or port (see
    // isMalformedAuthorityError), and for a scheme that does not decode to a
    // valid scheme.
    if (!isMalformedAuthorityError(parsed.error) && !hasMalformedScheme(parsed)) {
      uri = /** @type {T} */ (serialize(parsed, options))
    }
  } else if (typeof uri === 'object') {
    uri = /** @type {T} */ (parse(serialize(uri, options), options))
  }
  return uri
}

/**
 * @param {string} baseURI
 * @param {string} relativeURI
 * @param {import('./types/index').Options} [options]
 * @returns {string}
 */
function resolve (baseURI, relativeURI, options) {
  const schemelessOptions = options ? Object.assign({ scheme: 'null' }, options) : { scheme: 'null' }
  const baseParsed = parse(baseURI, schemelessOptions)
  const relativeParsed = parse(relativeURI, schemelessOptions)
  // resolve() returns a plain string with no error field, so the only safe
  // behavior for a malformed authority (literal backslash, a malformed /
  // whitespace-split authority introducer, a malformed IP-literal host, a path
  // that does not start with "/" after the authority, or an out-of-range port)
  // in either input is to throw rather than resolve it into a different, valid URI.
  if (isMalformedAuthorityError(baseParsed.error)) {
    throw new Error(baseParsed.error)
  }
  if (isMalformedAuthorityError(relativeParsed.error)) {
    throw new Error(relativeParsed.error)
  }
  if (hasMalformedScheme(baseParsed) || hasMalformedScheme(relativeParsed)) {
    throw new Error(MALFORMED_SCHEME_ERROR)
  }
  const resolved = resolveComponent(baseParsed, relativeParsed, schemelessOptions, true)
  schemelessOptions.skipEscape = true
  return serialize(resolved, schemelessOptions)
}

/**
 * @param {import ('./types/index').URIComponent} base
 * @param {import ('./types/index').URIComponent} relative
 * @param {import('./types/index').Options} [options]
 * @param {boolean} [skipNormalization=false]
 * @returns {import ('./types/index').URIComponent}
 */
function resolveComponent (base, relative, options, skipNormalization) {
  /** @type {import('./types/index').URIComponent} */
  const target = {}
  if (!skipNormalization) {
    base = parse(serialize(base, options), options) // normalize base component
    relative = parse(serialize(relative, options), options) // normalize relative component
  }
  options = options || {}

  if (!options.tolerant && relative.scheme) {
    target.scheme = relative.scheme
    // target.authority = relative.authority;
    target.userinfo = relative.userinfo
    target.host = relative.host
    target.port = relative.port
    target.path = removeDotSegments(relative.path || '')
    target.query = relative.query
  } else {
    if (relative.userinfo !== undefined || relative.host !== undefined || relative.port !== undefined) {
      // target.authority = relative.authority;
      target.userinfo = relative.userinfo
      target.host = relative.host
      target.port = relative.port
      target.path = removeDotSegments(relative.path || '')
      target.query = relative.query
    } else {
      if (!relative.path) {
        target.path = base.path
        if (relative.query !== undefined) {
          target.query = relative.query
        } else {
          target.query = base.query
        }
      } else {
        if (relative.path[0] === '/') {
          target.path = removeDotSegments(relative.path)
        } else {
          if ((base.userinfo !== undefined || base.host !== undefined || base.port !== undefined) && !base.path) {
            target.path = '/' + relative.path
          } else if (!base.path) {
            target.path = relative.path
          } else {
            target.path = base.path.slice(0, base.path.lastIndexOf('/') + 1) + relative.path
          }
          target.path = removeDotSegments(target.path)
        }
        target.query = relative.query
      }
      // target.authority = base.authority;
      target.userinfo = base.userinfo
      target.host = base.host
      target.port = base.port
    }
    target.scheme = base.scheme
  }

  target.fragment = relative.fragment

  return target
}

/**
 * @param {import ('./types/index').URIComponent|string} uriA
 * @param {import ('./types/index').URIComponent|string} uriB
 * @param {import ('./types/index').Options} options
 * @returns {boolean}
 */
function equal (uriA, uriB, options) {
  if (typeof uriA === 'string') {
    // A URI that parse() rejects as having a malformed authority (literal
    // backslash) does not identify any resource, so it is equal to nothing:
    // re-serializing it would compare a different, valid URI. The same holds
    // for a scheme that does not decode to a valid RFC 3986 scheme.
    const parsedA = parse(uriA, options)
    if (isMalformedAuthorityError(parsedA.error) || hasMalformedScheme(parsedA)) {
      return false
    }
    uriA = serializeComparableComponent(parsedA, options)
    if (uriA === undefined) {
      return false
    }
  } else if (typeof uriA === 'object') {
    uriA = serializeComparableComponent(uriA, options)
    if (uriA === undefined) {
      return false
    }
  }

  if (typeof uriB === 'string') {
    const parsedB = parse(uriB, options)
    if (isMalformedAuthorityError(parsedB.error) || hasMalformedScheme(parsedB)) {
      return false
    }
    uriB = serializeComparableComponent(parsedB, options)
    if (uriB === undefined) {
      return false
    }
  } else if (typeof uriB === 'object') {
    uriB = serializeComparableComponent(uriB, options)
    if (uriB === undefined) {
      return false
    }
  }

  return uriA.toLowerCase() === uriB.toLowerCase()
}

/**
 * @param {Readonly<import('./types/index').URIComponent>} cmpts
 * @param {import('./types/index').Options} [opts]
 * @returns {string}
 */
function serialize (cmpts, opts) {
  const component = {
    host: cmpts.host,
    scheme: cmpts.scheme,
    userinfo: cmpts.userinfo,
    port: cmpts.port,
    path: cmpts.path,
    query: cmpts.query,
    nid: cmpts.nid,
    nss: cmpts.nss,
    uuid: cmpts.uuid,
    fragment: cmpts.fragment,
    reference: cmpts.reference,
    resourceName: cmpts.resourceName,
    secure: cmpts.secure,
    error: ''
  }
  const options = Object.assign({}, opts)
  const uriTokens = []

  if (component.scheme) {
    component.scheme = decodeValidScheme(component.scheme)
  }

  // find scheme handler
  const schemeHandler = getSchemeHandler(options.scheme || component.scheme)

  // perform scheme specific serialization
  if (schemeHandler && schemeHandler.serialize) schemeHandler.serialize(component, options)

  if (component.path !== undefined) {
    if (!options.skipEscape) {
      component.path = escapePreservingEscapes(component.path)

      if (component.scheme !== undefined) {
        component.path = component.path.split('%3A').join(':')
      }
    } else {
      component.path = normalizePercentEncoding(component.path)
    }
  }

  if (options.reference !== 'suffix' && component.scheme) {
    // Scheme handlers may replace the scheme during serialization.
    component.scheme = decodeValidScheme(component.scheme)
    uriTokens.push(component.scheme, ':')
  }

  const authority = recomposeAuthority(component)
  if (authority !== undefined) {
    if (options.reference !== 'suffix') {
      uriTokens.push('//')
    }

    uriTokens.push(authority)

    if (component.path && component.path[0] !== '/') {
      uriTokens.push('/')
    }
  }
  if (component.path !== undefined) {
    let s = component.path

    if (!options.absolutePath && (!schemeHandler || !schemeHandler.absolutePath)) {
      s = removeDotSegments(s)
    }

    if (
      authority === undefined &&
      s[0] === '/' &&
      s[1] === '/'
    ) {
      // don't allow the path to start with "//"
      s = '/%2F' + s.slice(2)
    }

    uriTokens.push(s)
  }

  if (component.query !== undefined) {
    uriTokens.push('?', component.query)
  }

  if (component.fragment !== undefined) {
    uriTokens.push('#', component.fragment)
  }
  return uriTokens.join('')
}

const URI_PARSE = /^(?:([^#/:?]+):)?(?:\/\/((?:([^#/?@]*)@)?(\[[^#/?\]]+\]|[^#/:?]*)(?::(\d*))?))?([^#?]*)(?:\?([^#]*))?(?:#((?:.|[\n\r])*))?/u

// Captures the authority component (between "//" and the next "/", "?" or "#"),
// with or without a scheme prefix, for the literal-backslash rejection below.
const AUTHORITY_PREFIX = /^(?:[^#/:?]+:)?\/\/([^/?#]*)/

// Captures the leading authority-introducer region after an optional scheme: a
// run of forward slashes, backslashes, and the characters the WHATWG URL parser
// removes before parsing (TAB U+0009, LF U+000A, CR U+000D). A valid introducer
// is exactly "//". Node treats "\" as "/" on special schemes and strips those
// characters first, so forms like "\\", "/\", "\/", "/<TAB>/", or a leading
// "<TAB>//" reach an authority in Node while fast-uri's URI_PARSE folds them into
// the path group (host confusion / SSRF / redirect bypass).
const AUTHORITY_INTRODUCER_REGION = /^(?:[^#/:?]+:)?([/\\\t\n\r]*)/

const AUTHORITY_BACKSLASH_ERROR = 'URI authority must not contain a literal backslash.'
const AUTHORITY_INTRODUCER_WHITESPACE_ERROR = 'URI authority introducer must not contain whitespace.'
const HOST_MALFORMED_ERROR = 'URI host is malformed.'

// An authority must be followed by an empty path or one that starts with "/":
// anything else (e.g. "http://[::1]foo" or "http://example.com:80abc/path")
// would otherwise be re-serialized into a different, valid URI.
const AUTHORITY_PATH_ERROR = 'URI path must start with "/" when authority is present.'

/**
 * @param {string|undefined} error
 * @returns {boolean}
 */
function isMalformedAuthorityError (error) {
  return error === AUTHORITY_BACKSLASH_ERROR ||
    error === AUTHORITY_INTRODUCER_WHITESPACE_ERROR ||
    error === HOST_MALFORMED_ERROR ||
    error === AUTHORITY_PATH_ERROR ||
    error === MALFORMED_PORT_ERROR
}

/**
 * @param {import('./types/index').URIComponent} parsed
 * @param {RegExpMatchArray} matches
 * @returns {string|undefined}
 */
function getParseError (parsed, matches) {
  if (matches[2] !== undefined && parsed.path && parsed.path[0] !== '/') {
    return AUTHORITY_PATH_ERROR
  }

  if (typeof parsed.port === 'number' && (parsed.port < 0 || parsed.port > 65535)) {
    return MALFORMED_PORT_ERROR
  }

  return undefined
}

/**
 * @param {string} uri
 * @param {import('./types/index').Options} [opts]
 * @returns
 */
function parse (uri, opts) {
  const options = Object.assign({}, opts)
  /** @type {import('./types/index').URIComponent} */
  const parsed = {
    scheme: undefined,
    userinfo: undefined,
    host: '',
    port: undefined,
    path: '',
    query: undefined,
    fragment: undefined
  }

  let isIP = false
  let malformedIPLiteral = false
  if (options.reference === 'suffix') {
    if (options.scheme) {
      uri = options.scheme + ':' + uri
    } else {
      uri = '//' + uri
    }
  }

  // A literal backslash (U+005C) is not a valid RFC 3986 URI character and is
  // not an authority delimiter. Reject it in the authority rather than
  // rewriting it: normalizing "\" -> "/" (WHATWG error recovery) could silently
  // change the resource identified by an otherwise-invalid input, and lets "\"
  // act as a host delimiter here while Node's native URL parses a different
  // host (SSRF / redirect / origin-allowlist bypass). Percent-encoded %5C is
  // untouched and remains valid encoded data.
  const authorityMatch = uri.match(AUTHORITY_PREFIX)
  if (authorityMatch !== null && authorityMatch[1].indexOf('\\') !== -1) {
    parsed.error = AUTHORITY_BACKSLASH_ERROR
  }

  // Reject a malformed or whitespace-smuggled authority introducer. fast-uri
  // only recognizes a literal "//"; anything else in the leading separator run
  // (a backslash, or a "//" that appears only after removing the TAB/LF/CR that
  // Node strips) means the authority fast-uri parses differs from the one Node's
  // URL resolves. Reject rather than rewrite, mirroring the literal-backslash
  // guard above. Percent-encoded forms (%5C, %09) are untouched, valid data.
  const introducerMatch = uri.match(AUTHORITY_INTRODUCER_REGION)
  if (introducerMatch !== null) {
    const region = introducerMatch[1]
    const normalizedRegion = region.replace(/[\t\n\r]/g, '')
    // Two or more leading separators introduce an authority.
    if (normalizedRegion.length >= 2) {
      if (normalizedRegion.slice(0, 2) !== '//') {
        parsed.error = parsed.error || AUTHORITY_BACKSLASH_ERROR
      } else if (region.length !== normalizedRegion.length) {
        parsed.error = parsed.error || AUTHORITY_INTRODUCER_WHITESPACE_ERROR
      }
    }
  }

  const matches = uri.match(URI_PARSE)

  if (matches) {
    // store each component
    parsed.scheme = matches[1]
    parsed.userinfo = matches[3]
    parsed.host = matches[4]
    parsed.port = parseInt(matches[5], 10)
    parsed.path = matches[6] || ''
    parsed.query = matches[7]
    parsed.fragment = matches[8]

    // Decode and validate the scheme up front: percent-encoding hides
    // delimiters ("%2f%2f" -> "//") and control characters ("%0d%0a" -> CRLF)
    // from the parser, and decoding them later, after the authority has
    // already been resolved, lets normalization synthesize an authority or
    // smuggle a header break into the serialized output. A scheme that does
    // not decode to a valid RFC 3986 scheme is rejected, never rewritten.
    if (parsed.scheme !== undefined) {
      const decodedScheme = unescape(parsed.scheme)
      if (VALID_SCHEME.test(decodedScheme)) {
        parsed.scheme = decodedScheme.toLowerCase()
      } else {
        parsed.error = parsed.error || MALFORMED_SCHEME_ERROR
      }
    }

    // fix port number
    if (isNaN(parsed.port)) {
      parsed.port = matches[5]
    }

    // A malformed authority or port must never be canonicalized into a
    // different, valid URI: normalize() hands the input back untouched,
    // equal() fails and resolve() throws (see isMalformedAuthorityError).
    const parseError = getParseError(parsed, matches)
    if (parseError !== undefined) {
      parsed.error = parsed.error || parseError
    }

    if (parsed.host) {
      const ipv4result = isIPv4(parsed.host)
      if (ipv4result === false) {
        const bracketedIPLiteral = parsed.host[0] === '[' && parsed.host[parsed.host.length - 1] === ']'
        // A bracket anywhere in the host marks an IP-literal attempt, so an
        // unbalanced or misplaced one is malformed rather than a reg-name:
        // "[fe80::1" or "prefix]@127.0.0.1" would otherwise fall through to the
        // IDN/percent-decoding paths below and be repaired into a different host.
        const hasIPLiteralBracket = parsed.host.indexOf('[') !== -1 || parsed.host.indexOf(']') !== -1
        const ipv6result = normalizeIPv6(parsed.host)
        isIP = ipv6result.isIPV6 || ipv6result.isIPVFuture === true
        malformedIPLiteral = hasIPLiteralBracket && (!bracketedIPLiteral || ipv6result.error === true)
        parsed.host = isIP ? ipv6result.host : ipv6result.host.toLowerCase()

        if (malformedIPLiteral) {
          // A bracketed IP literal that does not parse must be rejected, not
          // rewritten: silently truncating it (e.g. "[::not-valid]" -> "[::]")
          // hands back a different, valid-looking host than the one supplied.
          parsed.error = parsed.error || HOST_MALFORMED_ERROR
        }
      } else {
        isIP = true
      }
    }
    if (parsed.scheme === undefined && parsed.userinfo === undefined && parsed.host === undefined && parsed.port === undefined && parsed.query === undefined && !parsed.path) {
      parsed.reference = 'same-document'
    } else if (parsed.scheme === undefined) {
      parsed.reference = 'relative'
    } else if (parsed.fragment === undefined) {
      parsed.reference = 'absolute'
    } else {
      parsed.reference = 'uri'
    }

    // check for reference errors
    if (options.reference && options.reference !== 'suffix' && options.reference !== parsed.reference) {
      parsed.error = parsed.error || 'URI is not a ' + options.reference + ' reference.'
    }

    // find scheme handler
    const schemeHandler = getSchemeHandler(options.scheme || parsed.scheme)

    // check if scheme can't handle IRIs
    if (!options.unicodeSupport && (!schemeHandler || !schemeHandler.unicodeSupport)) {
      // if host component is a domain name
      // A malformed IP literal is never handed to the WHATWG URL parser: it is
      // not a domain name, and some implementations "repair" it into a
      // different, valid host, which is exactly the silent rewrite this
      // rejection is meant to prevent.
      if (parsed.host && (options.domainHost || (schemeHandler && schemeHandler.domainHost)) && isIP === false && !malformedIPLiteral && nonSimpleDomain(parsed.host)) {
        // convert Unicode IDN -> ASCII IDN
        try {
          parsed.host = URL.domainToASCII(parsed.host.toLowerCase())
        } catch (e) {
          parsed.error = parsed.error || "Host's domain name can not be converted to ASCII: " + e
        }
      }
      // convert IRI -> URI
    }

    if (!schemeHandler || (schemeHandler && !schemeHandler.skipNormalize)) {
      if (uri.indexOf('%') !== -1) {
        // A validated IP literal is already normalized (its zone identifier
        // keeps its percent-encoded octets), and a malformed one is kept verbatim.
        // Otherwise only unreserved bytes are decoded, once, and any gen-delim
        // the decoding exposes is re-escaped: "%40", "%3A", "%2F", "%3F" or
        // "%23" must not turn into live authority syntax, and "%2540" must not
        // be decoded twice into a live "@".
        if (parsed.host !== undefined && !isIP && !malformedIPLiteral) {
          parsed.host = reescapeHostDelimiters(normalizePercentEncoding(parsed.host, true), isIP)
        }
      }
      if (parsed.path) {
        parsed.path = normalizePathEncoding(parsed.path)
      }
      if (parsed.fragment) {
        try {
          parsed.fragment = encodeURI(decodeURIComponent(parsed.fragment))
        } catch (e) {
          parsed.error = parsed.error || 'URI malformed'
        }
      }
    }

    // perform scheme specific parsing
    if (schemeHandler && schemeHandler.parse) {
      schemeHandler.parse(parsed, options)
    }
  } else {
    parsed.error = parsed.error || 'URI can not be parsed.'
  }
  return parsed
}

const fastUri = {
  SCHEMES,
  normalize,
  resolve,
  resolveComponent,
  equal,
  serialize,
  parse
}

module.exports = fastUri
module.exports.default = fastUri
module.exports.fastUri = fastUri
