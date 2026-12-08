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

const HOST = '127.0.0.1';
const NOME_TLS = 'mensageriat3.duckdns.org';
const PORTA = 9000;

async function main(): Promise<void> {
  const socket = await conectar(HOST, PORTA, NOME_TLS);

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
      socket.end(() => socket.destroy());
    }

    await recebimento;
  } finally {
    if (!socket.destroyed) socket.destroy();
  }
}

void main().catch((error: unknown) => {
  console.error(`Falha no cliente: ${mensagemErro(error)}`);
  process.exitCode = 1;
});
