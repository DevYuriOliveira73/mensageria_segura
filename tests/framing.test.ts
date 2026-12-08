import assert from 'node:assert/strict';
import test from 'node:test';
import { createConnection, createServer, type Socket } from 'node:net';

import {
  codificarFrame,
  DecodificadorFrames,
  ErroFrame,
  LIMITE_FRAME,
  LeitorTcp,
} from '../client/communication/framing.js';

test('codifica comprimento de 4 bytes big-endian e decodifica o payload', () => {
  const payload = Buffer.from('frame');
  const frame = codificarFrame(payload);

  assert.equal(frame.readUInt32BE(0), payload.length);
  assert.deepEqual(new DecodificadorFrames().adicionar(frame), [payload]);
});

test('mantém prefixo e corpo parciais até receber o frame completo', () => {
  const payload = Buffer.from('mensagem');
  const frame = codificarFrame(payload);
  const decoder = new DecodificadorFrames();

  assert.deepEqual(decoder.adicionar(frame.subarray(0, 2)), []);
  assert.deepEqual(decoder.adicionar(frame.subarray(2, 7)), []);
  assert.deepEqual(decoder.adicionar(frame.subarray(7)), [payload]);
});

test('decodifica múltiplos frames recebidos no mesmo chunk', () => {
  const first = Buffer.from('primeiro');
  const second = Buffer.from('segundo');
  const decoder = new DecodificadorFrames();

  assert.deepEqual(
    decoder.adicionar(Buffer.concat([codificarFrame(first), codificarFrame(second)])),
    [first, second],
  );
});

test('lê URL delimitada e preserva bytes seguintes para o próximo frame', async (t) => {
  const server = createServer();
  const accepted = new Promise<Socket>((resolve) => server.once('connection', resolve));
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');

  const client = createConnection({ host: '127.0.0.1', port: address.port });
  const peer = await accepted;
  await new Promise<void>((resolve, reject) => {
    client.once('connect', resolve);
    client.once('error', reject);
  });
  t.after(async () => {
    client.destroy();
    peer.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const reader = new LeitorTcp(client);
  const confirmation = Buffer.from('{"info":"connection_success"}');
  peer.write(Buffer.concat([
    Buffer.from('https://accounts.google.com/auth\n'),
    codificarFrame(confirmation),
  ]));

  assert.equal((await reader.lerLinha())?.toString('utf8'), 'https://accounts.google.com/auth');
  assert.deepEqual(await reader.lerFrame(), confirmation);
});

test('rejeita frames vazios ou acima do limite', () => {
  const decoder = new DecodificadorFrames();
  const emptyFrame = Buffer.alloc(4);
  const oversizedFrame = Buffer.alloc(4);
  oversizedFrame.writeUInt32BE(LIMITE_FRAME + 1);

  assert.throws(() => decoder.adicionar(emptyFrame), ErroFrame);
  assert.throws(() => decoder.adicionar(oversizedFrame), ErroFrame);
  assert.throws(() => codificarFrame(Buffer.alloc(LIMITE_FRAME + 1)), ErroFrame);
});
