import {
  validarSeqNo,
  validarTamanho,
  validarTamanhoMaximo,
} from '../helpers/validadores.js';
import { MAX_PLAINTEXT_E2E } from './e2e-cipher.js';
import type { E2EFrame } from './types.js';

const NONCE_LENGTH = 12;
const ID_LENGTH = 16;
const SEQ_LENGTH = 8;
const TAG_LENGTH = 16;

export function codificarFrameE2E(frame: E2EFrame): Buffer {
  validarTamanho(frame.senderId, ID_LENGTH, 'senderId');
  validarTamanho(frame.recipientId, ID_LENGTH, 'recipientId');
  if (frame.nonce.length !== NONCE_LENGTH || frame.tag.length !== TAG_LENGTH) {
    throw new Error('Nonce ou tag com tamanho inválido');
  }
  validarSeqNo(frame.seqNo);

  const seqBytes = Buffer.alloc(SEQ_LENGTH);
  seqBytes.writeBigUInt64BE(frame.seqNo);
  return Buffer.concat([
    frame.nonce,
    frame.senderId,
    frame.recipientId,
    seqBytes,
    frame.ciphertext,
    frame.tag,
  ]);
}

export function decodificarFrameE2E(bytes: Buffer): E2EFrame {
  const tamanhoCabecalho = NONCE_LENGTH + ID_LENGTH * 2 + SEQ_LENGTH;
  const tamanhoMinimo = tamanhoCabecalho + TAG_LENGTH;
  if (bytes.length < tamanhoMinimo) {
    throw new Error('Frame E2E truncado');
  }

  const nonce = Buffer.from(bytes.subarray(0, NONCE_LENGTH));
  const senderId = Buffer.from(bytes.subarray(NONCE_LENGTH, NONCE_LENGTH + ID_LENGTH));
  const inicioRecipient = NONCE_LENGTH + ID_LENGTH;
  const recipientId = Buffer.from(bytes.subarray(inicioRecipient, inicioRecipient + ID_LENGTH));
  const inicioSeq = inicioRecipient + ID_LENGTH;
  const seqNo = bytes.readBigUInt64BE(inicioSeq);
  const inicioCiphertext = inicioSeq + SEQ_LENGTH;
  const inicioTag = bytes.length - TAG_LENGTH;
  const ciphertext = Buffer.from(bytes.subarray(inicioCiphertext, inicioTag));
  const tag = Buffer.from(bytes.subarray(inicioTag));
  validarTamanhoMaximo(ciphertext, MAX_PLAINTEXT_E2E, 'Plaintext E2E');

  return { nonce, senderId, recipientId, seqNo, ciphertext, tag };
}
