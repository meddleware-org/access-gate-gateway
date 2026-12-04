// The machine credential (ADR-0016 stage 7): with UPSTREAM_OIDC_* set, the built Rust Worker gets a DPoP-bound token from a stand-in identity provider with a signed client
// assertion and presents `Authorization: DPoP <token>` plus a fresh proof for each request to a stand-in origin. The stand-ins verify the signatures for real (node:crypto),
// so a wrong claim, a wrong key or a wrong address fails here, not in production.
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import http from 'node:http'
import { fixture, nextIp } from './lib/fixture.mjs'
import { rawRequest } from './lib/http.mjs'
import { newWallet, proofToken } from './lib/proof.mjs'

const wallet = newWallet()
const b64u = (b) => Buffer.from(b).toString('base64url')
const ISSUER = 'https://idp.example/realms/x'
const CLIENT = 'relay-worker'

// The long-lived client key the Worker is configured with, as a private JWK.
const clientKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
const clientJwk = { ...clientKey.privateKey.export({ format: 'jwk' }), kid: 'relay-worker-1' }

/** Split and verify a compact ES256 JWS against `publicKey` (a KeyObject); returns the decoded header and claims. */
function openJws(jws, publicKey) {
  const [h, c, s] = jws.split('.')
  assert.ok(h && c && s, 'three parts')
  const ok = crypto.verify('sha256', Buffer.from(`${h}.${c}`), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url'))
  assert.ok(ok, 'the signature verifies')
  return { header: JSON.parse(Buffer.from(h, 'base64url')), claims: JSON.parse(Buffer.from(c, 'base64url')) }
}

/** A DPoP proof is checked against the public key it carries; returns header, claims and that key's thumbprint. */
function openDpop(proof) {
  const header = JSON.parse(Buffer.from(proof.split('.')[0], 'base64url'))
  const key = crypto.createPublicKey({ key: header.jwk, format: 'jwk' })
  const opened = openJws(proof, key)
  const canonical = `{"crv":"${header.jwk.crv}","kty":"EC","x":"${header.jwk.x}","y":"${header.jwk.y}"}`
  return { ...opened, jkt: b64u(crypto.createHash('sha256').update(canonical).digest()) }
}

/** A stand-in identity provider's token endpoint. `mode` is switched by the test: 'ok' or 'down'. */
async function startProvider() {
  const state = { mode: 'ok', requests: [], lifetime: 300, jtis: new Set() }
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', (c) => { body += c })
    req.on('end', () => {
      if (state.mode === 'down') { res.statusCode = 500; return res.end('{"error":"server_error"}') }
      const form = new URLSearchParams(body)
      // The request: client credentials, an assertion of the right type, the scope.
      assert.equal(form.get('grant_type'), 'client_credentials')
      assert.equal(form.get('client_id'), CLIENT)
      assert.equal(form.get('client_assertion_type'), 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
      assert.equal(form.get('scope'), 'relay:upload')
      // The assertion is signed by the client key and says what RFC 7523 requires.
      const a = openJws(form.get('client_assertion'), clientKey.publicKey)
      assert.deepEqual(a.header, { alg: 'ES256', typ: 'JWT', kid: 'relay-worker-1' })
      assert.equal(a.claims.iss, CLIENT)
      assert.equal(a.claims.sub, CLIENT)
      assert.equal(a.claims.aud, ISSUER)
      assert.ok(a.claims.exp - a.claims.iat <= 60 && a.claims.exp > Math.floor(Date.now() / 1000) - 5)
      assert.ok(!state.jtis.has(a.claims.jti), 'assertion ids are never reused')
      state.jtis.add(a.claims.jti)
      // The request names this software: a Worker's fetch sends none of its own, and the zone's rules refuse a request without a User-Agent.
      assert.match(req.headers['user-agent'] ?? '', /^access-gate-gateway\/\d+\.\d+\.\d+$/)
      // The DPoP proof for the token request: its key is the one the token gets bound to.
      const d = openDpop(req.headers.dpop)
      assert.equal(d.header.typ, 'dpop+jwt')
      assert.equal(d.claims.htm, 'POST')
      assert.equal(d.claims.htu, `http://${req.headers.host}${req.url}`)
      assert.equal(d.claims.ath, undefined)
      state.requests.push({ jkt: d.jkt })
      const token = `tok.${state.requests.length}.${b64u(crypto.randomBytes(8))}`
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify({ access_token: token, token_type: 'DPoP', expires_in: state.lifetime, scope: 'relay:upload' }))
    })
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const url = `http://127.0.0.1:${server.address().port}/token`
  return { state, url, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r) }) }
}

let provider
let f
before(async () => {
  provider = await startProvider()
  const vars = {
    SINGLE_USE: 'false',
    RATE_LIMIT_PER_MIN: '0',
    GATED_PREAUTH_RATE_LIMIT_PER_MIN: '0',
    CHALLENGE_RATE_LIMIT_PER_MIN: '0',
    UPSTREAM_OIDC_KEY: JSON.stringify(clientJwk),
    UPSTREAM_OIDC_TOKEN_URL: provider.url,
    UPSTREAM_OIDC_ISSUER: `${ISSUER}/`,
    UPSTREAM_OIDC_CLIENT_ID: CLIENT,
    UPSTREAM_AUTH_HEADERS: JSON.stringify([{ name: 'CF-Access-Client-Id', value: 'svc-id' }]),
  }
  f = await fixture({ name: 'machine', vars })
  f.rpc.state.owners.add(wallet.address)
})
after(async () => { await f.close(); await provider.close() })

/** A request through the gated path with a fresh signed proof (the gate's own `Authorization: Bearer`), plus any extra client headers. */
async function gated(fx, { method = 'POST', path = '/v1/blob-upload-relay', headers = {}, body = null } = {}) {
  const token = await proofToken({ base: fx.base, wallet })
  return await rawRequest(fx.base, { method, path, headers: { authorization: `Bearer ${token}`, 'CF-Connecting-IP': nextIp(), ...headers }, body })
}

describe('machine credential', () => {
  it('presents a token and a proof for exactly this request, next to the Access headers', async () => {
    f.up.reset()
    const res = await gated(f, { path: '/v1/blob-upload-relay?x=1&y=2', body: Buffer.from('payload') })
    assert.equal(res.status, 200)
    assert.equal(f.up.seen.length, 1)
    const h = f.up.seen[0].headers
    // The token, with the DPoP scheme; the gate's own Bearer proof never reaches the origin.
    assert.match(h.authorization, /^DPoP tok\.\d+\./)
    const token = h.authorization.slice('DPoP '.length)
    const d = openDpop(h.dpop)
    assert.equal(d.header.typ, 'dpop+jwt')
    assert.equal(d.claims.htm, 'POST')
    // The address is the upstream's, the path as sent, without the query (RFC 9449 §4.2).
    assert.equal(d.claims.htu, `${f.up.url}/v1/blob-upload-relay`)
    assert.equal(d.claims.ath, b64u(crypto.createHash('sha256').update(token).digest()))
    // The proof was made by the key the token request named (so the provider bound the token to it).
    assert.equal(d.jkt, provider.state.requests.at(-1).jkt)
    // The outer lock's header is still there.
    assert.equal(h['cf-access-client-id'], 'svc-id')
  })

  it('makes a new proof for every request and asks the provider once for the token', async () => {
    f.up.reset()
    const before = provider.state.requests.length
    const a = await gated(f, { path: '/v1/a' })
    const b = await gated(f, { method: 'PUT', path: '/v1/b', body: Buffer.from('x') })
    assert.equal(a.status, 200)
    assert.equal(b.status, 200)
    const [pa, pb] = f.up.seen.map((r) => openDpop(r.headers.dpop))
    assert.notEqual(pa.claims.jti, pb.claims.jti)
    assert.equal(pa.claims.htm, 'POST')
    assert.equal(pb.claims.htm, 'PUT')
    assert.equal(pa.claims.htu, `${f.up.url}/v1/a`)
    assert.equal(pb.claims.htu, `${f.up.url}/v1/b`)
    // Both used one token (the isolate cached it; at most one request to the provider since the first test).
    assert.equal(f.up.seen[0].headers.authorization, f.up.seen[1].headers.authorization)
    assert.ok(provider.state.requests.length - before <= 1)
  })

  it("never lets a client supply the origin's credential", async () => {
    f.up.reset()
    const res = await gated(f, { headers: { dpop: 'evil.proof.here' } })
    assert.equal(res.status, 200)
    const h = f.up.seen[0].headers
    assert.notEqual(h.dpop, 'evil.proof.here')
    assert.match(h.authorization, /^DPoP /)
  })

  it('fails closed when the provider is down (and the origin is never called)', async () => {
    // A fresh isolate has no token: switch the provider off, then ask a Worker whose token has not been fetched.
    const strict = await fixture({
      name: 'machine-strict',
      vars: { SINGLE_USE: 'false', RATE_LIMIT_PER_MIN: '0', GATED_PREAUTH_RATE_LIMIT_PER_MIN: '0', CHALLENGE_RATE_LIMIT_PER_MIN: '0', UPSTREAM_OIDC_KEY: JSON.stringify(clientJwk), UPSTREAM_OIDC_TOKEN_URL: 'http://127.0.0.1:1/token', UPSTREAM_OIDC_ISSUER: ISSUER, UPSTREAM_OIDC_CLIENT_ID: CLIENT, UPSTREAM_OIDC_OPTIONAL: 'false' },
    })
    try {
      strict.rpc.state.owners.add(wallet.address)
      const res = await gated(strict)
      assert.equal(res.status, 502)
      assert.equal(strict.up.seen.length, 0)
    } finally { await strict.close() }
  })

  it('in the optional (rollout) mode goes on without the credential when the provider cannot be reached', async () => {
    const lenient = await fixture({
      name: 'machine-optional',
      vars: {
        SINGLE_USE: 'false', RATE_LIMIT_PER_MIN: '0', GATED_PREAUTH_RATE_LIMIT_PER_MIN: '0', CHALLENGE_RATE_LIMIT_PER_MIN: '0',
        UPSTREAM_OIDC_KEY: JSON.stringify(clientJwk), UPSTREAM_OIDC_TOKEN_URL: 'http://127.0.0.1:1/token', UPSTREAM_OIDC_ISSUER: ISSUER, UPSTREAM_OIDC_CLIENT_ID: CLIENT,
        UPSTREAM_OIDC_OPTIONAL: 'true', UPSTREAM_AUTH_HEADERS: JSON.stringify([{ name: 'CF-Access-Client-Id', value: 'svc-id' }]),
      },
    })
    try {
      lenient.rpc.state.owners.add(wallet.address)
      const res = await gated(lenient, { path: '/v1/optional' })
      assert.equal(res.status, 200)
      const h = lenient.up.seen[0].headers
      // Only the outer lock's header: no token, no proof.
      assert.equal(h.authorization, undefined)
      assert.equal(h.dpop, undefined)
      assert.equal(h['cf-access-client-id'], 'svc-id')
    } finally { await lenient.close() }
  })
})
