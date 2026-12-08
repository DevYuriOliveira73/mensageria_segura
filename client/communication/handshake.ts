import { isUtf8 } from 'node:buffer';
import { ErroHandshake } from '../helpers/erroHandshake.js';
import { gerarParX25519, type ParX25519 } from '../cryptography/keys.js';
import { escreverTcp, LeitorTcp } from './framing.js';
import type { TLSSocket } from 'node:tls';

const LIMITE_URL_OAUTH = 16 * 1024;
const LIMITE_ID_CONEXAO = 128;

export interface SessaoHandshake {
  clientId: string;
  keyPair: ParX25519;
  auth: AuthCliente;
}

export interface AuthCliente {
  id_token: string;
  email: string;
  google_sub: string;
}

export async function executarHandshake(
  socket: TLSSocket,
  leitor: LeitorTcp,
  aoReceberUrl: (url: string) => void,
): Promise<SessaoHandshake> {
  const urlBytes = await leitor.lerLinha(LIMITE_URL_OAUTH);
  if (urlBytes === null) {
    throw new ErroHandshake('Servidor encerrou antes de enviar a URL OAuth');
  }
  if (!isUtf8(urlBytes)) {
    throw new ErroHandshake('URL OAuth recebida não é UTF-8 válido');
  }

  const authorizationUrl = validarUrlOAuth(urlBytes.toString('utf8'));
  aoReceberUrl(authorizationUrl);

  const payload = await leitor.lerFrame();
  if (payload === null) {
    throw new ErroHandshake('Servidor encerrou antes da confirmação OAuth');
  }
  const { clientId, auth } = validarConfirmacaoOAuth(payload);
  const keyPair = gerarParX25519();
  await escreverTcp(socket, keyPair.publicKey);

  return { clientId, keyPair, auth };
}

export function validarUrlOAuth(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ErroHandshake('Servidor enviou uma URL OAuth inválida');
  }

  if (
    url.protocol !== 'https:' ||
    url.hostname !== 'accounts.google.com' ||
    url.searchParams.get('response_type') !== 'code' ||
    !url.searchParams.has('state') ||
    !url.searchParams.has('nonce') ||
    !url.searchParams.has('code_challenge') ||
    url.searchParams.get('code_challenge_method') !== 'S256'
  ) {
    throw new ErroHandshake('URL OAuth não corresponde ao fluxo Google Authorization Code + PKCE');
  }

  return url.toString();
}

export function validarConfirmacaoOAuth(
  payload: Buffer,
): { clientId: string; auth: AuthCliente } {
  let envelope: unknown;
  try {
    envelope = JSON.parse(payload.toString('utf8')) as unknown;
  } catch (error) {
    throw new ErroHandshake(`JSON de confirmação OAuth inválido: ${mensagemErro(error)}`);
  }
  if (!isRecord(envelope)) {
    throw new ErroHandshake('Confirmação OAuth deve ser um objeto JSON');
  }
  if (envelope.sender_id !== 'servidor' || envelope.control !== true) {
    throw new ErroHandshake('Resposta não é a mensagem de controle do servidor');
  }
  if (
    typeof envelope.recipient_id !== 'string' ||
    typeof envelope.ciphertext !== 'string'
  ) {
    throw new ErroHandshake('Envelope de confirmação OAuth inválido');
  }

  let control: unknown;
  try {
    control = JSON.parse(envelope.ciphertext) as unknown;
  } catch (error) {
    throw new ErroHandshake(`Conteúdo da confirmação OAuth inválido: ${mensagemErro(error)}`);
  }
  if (
    !isRecord(control) ||
    control.info !== 'connection_success' ||
    !Array.isArray(control.data) ||
    control.data.length !== 1 ||
    typeof control.data[0] !== 'string'
  ) {
    throw new ErroHandshake('Servidor não confirmou connection_success');
  }
  const auth = validarAuth(control.auth);

  const clientId = control.data[0];
  if (
    clientId.length > LIMITE_ID_CONEXAO ||
    !/^[A-Za-z0-9_-]{43}$/.test(clientId) ||
    envelope.recipient_id !== clientId
  ) {
    throw new ErroHandshake('ID da conexão OAuth inválido ou inconsistente');
  }

  return {
    clientId,
    auth,
  };
}

function validarAuth(value: unknown): AuthCliente {
  if (
    !isRecord(value) ||
    typeof value.id_token !== 'string' ||
    value.id_token.length === 0 ||
    typeof value.email !== 'string' ||
    value.email.length === 0 ||
    typeof value.google_sub !== 'string' ||
    value.google_sub.length === 0
  ) {
    throw new ErroHandshake('Dados de autenticação OAuth inválidos');
  }

  return {
    id_token: value.id_token,
    email: value.email,
    google_sub: value.google_sub,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function mensagemErro(error: unknown): string {
  return error instanceof Error ? error.message : 'erro desconhecido';
}
