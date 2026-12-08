import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createConnection,
  createServer,
  type Socket,
} from 'node:net';

import { CanalSeguro } from '../client/communication/canal.js';
import { codificarFrame, escreverTcp, LeitorTcp } from '../client/communication/framing.js';

test('canal troca JSON enquadrado sem cifrar o envelope de aplicação', async (t) => {
  const server = createServer();
  const accepted = new Promise<Socket>((resolve) => {
    server.once('connection', resolve);
  });
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address !== 'string');

  const clientSocket = createConnection({ host: '127.0.0.1', port: address.port });
  const serverSocket = await accepted;
  await new Promise<void>((resolve, reject) => {
    clientSocket.once('connect', resolve);
    clientSocket.once('error', reject);
  });
  t.after(async () => {
    clientSocket.destroy();
    serverSocket.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const clientReader = new LeitorTcp(clientSocket);
  const serverReader = new LeitorTcp(serverSocket);
  const canal = new CanalSeguro(clientSocket, clientReader);

  const sentJson = JSON.stringify({ sender_id: 'client', ciphertext: 'e2e-payload' });
  await canal.enviarJson(sentJson);
  assert.deepEqual(await serverReader.lerFrame(), Buffer.from(sentJson));

  const replyJson = JSON.stringify({ sender_id: 'servidor', control: true });
  await escreverTcp(serverSocket, codificarFrame(Buffer.from(replyJson)));
  assert.equal(await canal.receberJson(), replyJson);
});
