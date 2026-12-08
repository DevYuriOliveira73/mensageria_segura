import assert from 'node:assert/strict';
import test from 'node:test';

import {
  analisarEnvelope,
  criarEnvelopeMensagem,
  serializarEnvelope,
} from '../client/communication/envelope.js';

const idA = '00000000-0000-4000-8000-000000000001';
const idB = '00000000-0000-4000-8000-000000000002';
const nonce = Buffer.from('0102030405060708090a0b0c', 'hex');

test('round-trip preserva seq_no numérico aceito pelo servidor', () => {
  const seqNo = 9_007_199_254_740_990n;
  const original = criarEnvelopeMensagem(idA, idB, seqNo, nonce, Buffer.from([1, 2, 3]));
  const decoded = analisarEnvelope(serializarEnvelope(original));

  assert.equal(decoded.kind, 'message');
  if (decoded.kind !== 'message') return;
  assert.equal(decoded.seqNo, seqNo);
  assert.deepEqual(decoded.nonce, nonce);
  assert.deepEqual(decoded.ciphertext, Buffer.from([1, 2, 3]));
});

test('rejeita seq_no que não pode ser representado no JSON numérico do servidor', () => {
  const original = criarEnvelopeMensagem(
    idA,
    idB,
    9_007_199_254_740_993n,
    nonce,
    Buffer.from([1, 2, 3]),
  );
  assert.throws(() => serializarEnvelope(original), /limite numérico aceito pelo servidor/);
});

test('aceita controle new_user com ID e chave X25519 raw em Base64', () => {
  const serverId = Buffer.alloc(32, 7).toString('base64url');
  const control = {
    sender_id: 'servidor',
    recipient_id: idA,
    seq_no: 0,
    nonce: '',
    control: true,
    ciphertext: JSON.stringify({
      info: 'new_user',
      data: [serverId, Buffer.alloc(32, 7).toString('base64')],
    }),
  };
  const envelope = analisarEnvelope(JSON.stringify(control));

  assert.equal(envelope.kind, 'control');
  if (envelope.kind !== 'control') return;
  assert.equal(envelope.info, 'new_user');
  assert.equal(envelope.data[0], serverId);
});

test('aceita user_exit enviado pelo servidor e identifica a sessão encerrada', () => {
  const disconnectedId = Buffer.alloc(32, 8).toString('base64url');
  const control = {
    sender_id: 'servidor',
    recipient_id: idA,
    seq_no: 0,
    nonce: '',
    control: true,
    ciphertext: JSON.stringify({
      info: 'user_exit',
      data: [disconnectedId],
    }),
  };
  const envelope = analisarEnvelope(JSON.stringify(control));

  assert.equal(envelope.kind, 'control');
  if (envelope.kind !== 'control') return;
  assert.equal(envelope.info, 'user_exit');
  assert.deepEqual(envelope.data, [disconnectedId]);
});

test('rejeita Base64, nonce, destino e estrutura de controle inválidos', () => {
  const valid = {
    sender_id: idA,
    recipient_id: idB,
    seq_no: '0',
    nonce: nonce.toString('base64'),
    ciphertext: Buffer.from([1]).toString('base64'),
  };

  assert.throws(
    () => analisarEnvelope(JSON.stringify({ ...valid, nonce: '***' })),
    /Base64/,
  );
  assert.throws(
    () => analisarEnvelope(JSON.stringify({ ...valid, recipient_id: 'server' })),
    /Base64URL SHA-256/,
  );
  assert.throws(
    () => analisarEnvelope(JSON.stringify({
      ...valid,
      seq_no: 0,
      control: true,
      sender_id: 'servidor',
      ciphertext: JSON.stringify({
        info: 'new_user',
        data: [idB, 'AQ=='],
      }),
    })),
    /32 bytes/,
  );
});
