import { isUtf8 } from 'node:buffer';

import {
  decodificarFrameE2E,
  decryptMessage,
} from '../../cryptography/e2e.js';
import { idClienteEmBytes } from '../../communication/envelope.js';
import type { MensagemEnvelope } from '../../communication/types.js';
import type { Peer } from '../interfaces.js';

export function tratarMensagem(
  envelope: MensagemEnvelope,
  clientId: string,
  peers: Map<string, Peer>,
): void {
  const peerId = envelope.senderId;
  const peer = peers.get(peerId);
  if (!peer) {
    throw new Error('Remetente ainda não está registrado como peer');
  }

  const frame = decodificarFrameE2E(envelope.ciphertext);
  if (frame.seqNo !== envelope.seqNo) {
    throw new Error('seq_no do envelope não corresponde ao frame E2E');
  }
  if (!frame.nonce.equals(envelope.nonce)) {
    throw new Error('nonce do envelope não corresponde ao frame E2E');
  }
  if (!frame.senderId.equals(idClienteEmBytes(envelope.senderId))) {
    throw new Error('sender_id do envelope não corresponde ao frame E2E');
  }
  if (!frame.recipientId.equals(idClienteEmBytes(clientId))) {
    throw new Error('recipient_id do frame E2E não corresponde ao cliente');
  }

  const plaintext = decryptMessage(peer.state, frame);
  if (!isUtf8(plaintext)) {
    throw new Error('Mensagem E2E não é UTF-8 válido');
  }
  console.log(`\n[${envelope.senderId}] ${plaintext.toString('utf8')}`);
}
