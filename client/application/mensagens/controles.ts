import type { KeyObject } from 'node:crypto';

import {
  decodificarChavePublica,
  idClienteEmBytes,
} from '../../communication/envelope.js';
import type { ControleEnvelope } from '../../communication/types.js';
import { criarEstadoPar } from '../../cryptography/e2e.js';
import {
  derivarChavesPar,
  segredoCompartilhado,
} from '../../cryptography/keys.js';
import type { Peer } from '../interfaces.js';

export function tratarControle(
  envelope: ControleEnvelope,
  clientId: string,
  privateKey: KeyObject,
  publicKey: Buffer,
  peers: Map<string, Peer>,
): void {
  if (envelope.info === 'user_exit') {
    const departedId = envelope.data[0];
    peers.delete(departedId);
    console.log(`\n${departedId} desconectou.`);
    return;
  }

  const peerId = envelope.data[0];
  if (peerId === clientId) {
    throw new Error('Servidor anunciou este cliente como um peer remoto');
  }
  const peerPublicKey = decodificarChavePublica(envelope.data[1]);
  const previousPeer = peers.get(peerId);
  if (previousPeer?.publicKey.equals(peerPublicKey)) {
    console.error(`new_user repetido com a mesma chave para ${peerId}; estado mantido.`);
    return;
  }

  const sharedSecret = segredoCompartilhado(privateKey, peerPublicKey);
  const pairKeys = derivarChavesPar(
    idClienteEmBytes(clientId),
    publicKey,
    idClienteEmBytes(peerId),
    peerPublicKey,
    sharedSecret,
  );
  peers.set(peerId, {
    publicKey: Buffer.from(peerPublicKey),
    state: criarEstadoPar(pairKeys.keySend, pairKeys.keyRecv),
  });
  console.log(`\n${previousPeer ? 'Chave de peer atualizada' : 'Peer disponível'}: ${peerId}`);
}
