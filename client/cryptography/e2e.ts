export {
  criarEstadoPar,
  decryptMessage,
  encryptMessage,
  montarNonce,
  validarNonce,
  MAX_PLAINTEXT_E2E,
} from './e2e-cipher.js';
export {
  codificarFrameE2E,
  decodificarFrameE2E,
} from './e2e-frame.js';
export type { E2EFrame, PeerState } from './types.js';
