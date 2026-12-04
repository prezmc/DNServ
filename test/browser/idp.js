// A minimal OpenID Connect provider for the single sign-on step: it signs
// in whoever `as` says at once, checking the client secret and PKCE.
'use strict';
const crypto = require('node:crypto');
const http = require('node:http');

const b64u = (b) => Buffer.from(b).toString('base64url');

function fakeIdP() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };
  const codes = new Map();
  const idp = { claims: {}, as(c) { idp.claims = c; } };
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, idp.url);
    const json = (code, v) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(v)); };
    if (u.pathname === '/.well-known/openid-configuration') {
      return json(200, { issuer: idp.url, authorization_endpoint: idp.url + '/authorize', token_endpoint: idp.url + '/token', jwks_uri: idp.url + '/jwks',
        id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'] });
    }
    if (u.pathname === '/jwks') return json(200, { keys: [jwk] });
    if (u.pathname === '/authorize') {
      const q = u.searchParams;
      // Only ever sends the browser back to a local test node.
      if (!/^http:\/\/127\.0\.0\.1:\d+\/api\/v1\/auth\/sso\/callback$/.test(q.get('redirect_uri') || '')) { res.writeHead(400); return res.end(); }
      const code = crypto.randomBytes(12).toString('hex');
      codes.set(code, { nonce: q.get('nonce'), challenge: q.get('code_challenge'), redirect: q.get('redirect_uri') });
      res.writeHead(302, { Location: q.get('redirect_uri') + '?code=' + code + '&state=' + encodeURIComponent(q.get('state')) });
      return res.end();
    }
    if (u.pathname === '/token' && req.method === 'POST') {
      let body = '';
      req.on('data', d => { body += d; });
      req.on('end', () => {
        const f = new URLSearchParams(body);
        let id = f.get('client_id'), secret = f.get('client_secret');
        const basic = /^Basic (.+)$/.exec(req.headers.authorization || '');
        if (basic) [id, secret] = Buffer.from(basic[1], 'base64').toString().split(':').map(decodeURIComponent);
        const c = codes.get(f.get('code'));
        codes.delete(f.get('code'));
        const challenge = crypto.createHash('sha256').update(f.get('code_verifier') || '').digest('base64url');
        if (!c || id !== 'dnserv' || secret !== 's3cret' || c.challenge !== challenge || c.redirect !== f.get('redirect_uri')) return json(400, { error: 'invalid_grant' });
        const now = Math.floor(Date.now() / 1000);
        const head = b64u(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' }));
        const payload = b64u(JSON.stringify({ ...idp.claims, iss: idp.url, aud: 'dnserv', nonce: c.nonce, iat: now, exp: now + 300 }));
        const sig = crypto.sign('RSA-SHA256', Buffer.from(head + '.' + payload), privateKey).toString('base64url');
        json(200, { access_token: 'at', token_type: 'Bearer', expires_in: 300, id_token: head + '.' + payload + '.' + sig });
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  return new Promise(resolve => srv.listen(0, '127.0.0.1', () => {
    idp.url = 'http://127.0.0.1:' + srv.address().port;
    idp.close = () => new Promise(r => srv.close(() => r()));
    resolve(idp);
  }));
}

module.exports = { fakeIdP };
