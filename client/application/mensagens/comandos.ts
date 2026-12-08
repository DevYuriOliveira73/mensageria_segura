import { CanalSeguro } from '../../communication/canal.js';
import {
  criarEnvelopeMensagem,
  idClienteEmBytes,
  serializarEnvelope,
} from '../../communication/envelope.js';
import {
  codificarFrameE2E,
  encryptMessage,
  MAX_PLAINTEXT_E2E,
} from '../../cryptography/e2e.js';
import type { Peer } from '../interfaces.js';

export async function processarComando(
  command: string,
  canal: CanalSeguro,
  clientId: string,
  peers: Map<string, Peer>,
): Promise<void> {
  if (command === '/peers') {
    const ids = [...peers.keys()];
    console.log(ids.length === 0 ? 'Nenhum peer conectado.' : ids.join('\n'));
    return;
  }
  if (command === '/help') {
    console.log('Comandos: /peers, /msg <client_id> <mensagem>, /quit');
    return;
  }

  const match = /^\/msg\s+(\S+)\s+([\s\S]*)$/.exec(command);
  if (!match) {
    throw new Error('Comando inválido. Use /msg <client_id> <mensagem>.');
  }

  const recipientId = match[1];
  const peer = peers.get(recipientId);
  if (!peer) {
    throw new Error(`Peer ${recipientId} não está conectado`);
  }
  const plaintext = Buffer.from(match[2], 'utf8');
  if (plaintext.length > MAX_PLAINTEXT_E2E) {
    throw new Error(`Mensagem excede o limite de ${MAX_PLAINTEXT_E2E} bytes`);
  }

  const frame = encryptMessage(
    peer.state,
    plaintext,
    idClienteEmBytes(clientId),
    idClienteEmBytes(recipientId),
  );
  const encodedFrame = codificarFrameE2E(frame);
  const envelope = criarEnvelopeMensagem(
    clientId,
    recipientId,
    frame.seqNo,
    frame.nonce,
    encodedFrame,
  );
  await canal.enviarJson(serializarEnvelope(envelope));
}
