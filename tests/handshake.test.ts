import assert from 'node:assert/strict';
import test from 'node:test';

import {
  validarConfirmacaoOAuth,
  validarUrlOAuth,
} from '../client/communication/handshake.js';

const authorizationUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
authorizationUrl.searchParams.set('response_type', 'code');
authorizationUrl.searchParams.set('state', 'state-value');
authorizationUrl.searchParams.set('nonce', 'nonce-value');
authorizationUrl.searchParams.set('code_challenge', 'challenge-value');
authorizationUrl.searchParams.set('code_challenge_method', 'S256');

const clientId = Buffer.alloc(32, 7).toString('base64url');

test('OAuth aceita apenas URL Google Authorization Code com PKCE S256', () => {
  assert.equal(validarUrlOAuth(authorizationUrl.toString()), authorizationUrl.toString());
  assert.throws(
    () => validarUrlOAuth(authorizationUrl.toString().replace('accounts.google.com', 'attacker.example')),
    /URL OAuth/,
  );
  const noPkce = new URL(authorizationUrl);
  noPkce.searchParams.delete('code_challenge');
  assert.throws(() => validarUrlOAuth(noPkce.toString()), /URL OAuth/);
});

test('OAuth aceita confirmação real do servidor e retorna o ID da conexão', () => {
  const frame = Buffer.from(JSON.stringify({
    sender_id: 'servidor',
    recipient_id: clientId,
    seq_no: 0,
    nonce: '',
    ciphertext: JSON.stringify({
      info: 'connection_success',
      data: [clientId],
    }),
    control: true,
  }));
  assert.equal(validarConfirmacaoOAuth(frame), clientId);

  const inconsistent = JSON.parse(frame.toString('utf8')) as Record<string, unknown>;
  inconsistent.recipient_id = 'A'.repeat(43);
  assert.throws(
    () => validarConfirmacaoOAuth(Buffer.from(JSON.stringify(inconsistent))),
    /inconsistente/,
  );
});
