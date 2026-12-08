import type { KeyObject } from 'node:crypto';

import { CanalSeguro } from '../../communication/canal.js';
import { analisarEnvelope } from '../../communication/envelope.js';
import type { ControleEnvelope, MensagemEnvelope } from '../../communication/types.js';
import type { Peer } from '../interfaces.js';
import { tratarControle } from './controles.js';
import { tratarMensagem } from './mensagem-recebida.js';

export async function receberMensagens(
  canal: CanalSeguro,
  clientId: string,
  privateKey: KeyObject,
  publicKey: Buffer,
  peers: Map<string, Peer>,
  encerrando: () => boolean,
): Promise<void> {
  try {
    while (true) {
      const json = await canal.receberJson();
      if (json === null) {
        if (!encerrando()) console.log('\nServidor encerrou a conexão.');
        return;
      }

      const envelope = analisarEnvelope(json);
      if (envelope.recipientId !== clientId) {
        throw new Error('Envelope recebido tem destinatário diferente deste cliente');
      }

      if (envelope.kind === 'control') {
        tratarControle(envelope, clientId, privateKey, publicKey, peers);
        continue;
      }

      try {
        tratarMensagem(envelope, clientId, peers);
      } catch (error) {
        console.error(
          `Mensagem de ${envelope.senderId} rejeitada: ${mensagemErro(error)}`,
        );
      }
    }
  } catch (error) {
    if (!encerrando()) {
      console.error(`Canal encerrado: ${mensagemErro(error)}`);
      process.exitCode = 1;
    }
  } finally {
    process.stdin.destroy();
  }
}

function mensagemErro(error: unknown): string {
  return error instanceof Error ? error.message : 'erro desconhecido';
}
