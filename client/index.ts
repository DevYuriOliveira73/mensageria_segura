import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { CanalSeguro } from './communication/canal.js';
import { LeitorTcp } from './communication/framing.js';
import { executarHandshake } from './communication/handshake.js';
import {
  abrirNavegador,
  conectar,
  linhasDeEntrada,
  mensagemErro
} from './application/runtime.js';
import {
  receberMensagens,
  processarComando,
} from './application/mensagens.js';
import type { Peer } from './application/interfaces.js';

const HOST_PADRAO = '127.0.0.1';
const NOME_TLS_PADRAO = 'mensageriat3.duckdns.org';
const PORTA_PADRAO = 9000;

async function main(): Promise<void> {
  const config = lerConfiguracao(process.argv.slice(2));
  if (config === null) return;
  const ca = config.caFile ? readFileSync(config.caFile) : undefined;
  const socket = await conectar(config.host, config.port, config.tlsServerName, ca);

  try {
    const leitor = new LeitorTcp(socket);
    const sessao = await executarHandshake(socket, leitor, (url) => {
      console.log('Autentique-se no Google usando a URL recebida do servidor:');
      console.log(url);
      abrirNavegador(url);
    });
    const canal = new CanalSeguro(socket, leitor);
    const peers = new Map<string, Peer>();

    console.log(`Conectado como ${sessao.clientId}`);
    console.log('Comandos: /peers, /msg <client_id> <mensagem>, /quit');
    let encerrando = false;
    const recebimento = receberMensagens(
      canal,
      sessao.clientId,
      sessao.keyPair.privateKey,
      sessao.keyPair.publicKey,
      peers,
      () => encerrando,
    );

    try {
      process.stdout.write('> ');
      for await (const line of linhasDeEntrada()) {
        const command = line.trim();
        if (command.length === 0) {
          process.stdout.write('> ');
          continue;
        }
        if (command === '/quit') break;
        try {
          await processarComando(command, canal, sessao.clientId, peers);
        } catch (error) {
          console.error(`Comando rejeitado: ${mensagemErro(error)}`);
          if (socket.destroyed) throw error;
        }
        process.stdout.write('> ');
      }
    } finally {
      encerrando = true;
      socket.end();
    }

    await recebimento;
  } finally {
    if (!socket.destroyed) socket.destroy();
  }
}

interface Configuracao {
  host: string;
  port: number;
  tlsServerName: string;
  caFile?: string;
}

function lerConfiguracao(args: string[]): Configuracao | null {
  const config: Configuracao = {
    host: HOST_PADRAO,
    port: Number(process.env.SERVER_PORT ?? PORTA_PADRAO),
    tlsServerName: process.env.SERVER_TLS_SERVER_NAME ?? NOME_TLS_PADRAO,
    ...(process.env.SERVER_CA_FILE
      ? { caFile: resolve(process.env.SERVER_CA_FILE) }
      : {}),
  };

  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (argument === '--help' || argument === '-h') {
      console.log('Uso: npm run client -- [--host HOST] [--port PORT] [--tls-server-name NAME] [--ca-file PEM]');
      return null;
    }
    const value = args[index + 1];
    if (!value || value.startsWith('--')) {
      throw new Error(`Valor ausente para ${argument}`);
    }
    if (argument === '--host') {
      config.host = value;
    } else if (argument === '--port') {
      config.port = Number(value);
    } else if (argument === '--tls-server-name') {
      config.tlsServerName = value;
    } else if (argument === '--ca-file') {
      config.caFile = resolve(value);
    } else {
      throw new Error(`Argumento desconhecido: ${argument}`);
    }
    index += 1;
  }

  if (
    config.host.length === 0 ||
    config.tlsServerName.length === 0 ||
    !Number.isInteger(config.port) ||
    config.port < 1 ||
    config.port > 65535
  ) {
    throw new Error('Host ou porta do servidor inválidos');
  }
  return config;
}

void main().catch((error: unknown) => {
  console.error(`Falha no cliente: ${mensagemErro(error)}`);
  process.exitCode = 1;
});
