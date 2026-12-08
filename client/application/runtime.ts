import { spawn } from 'node:child_process';
import { isIP } from 'node:net';
import { connect as connectTls, type TLSSocket } from 'node:tls';

export async function conectar(
  host: string,
  port: number,
  tlsServerName: string,
  ca?: Buffer,
): Promise<TLSSocket> {
  const socket = connectTls({
    host,
    port,
    ...(ca ? { ca } : {}),
    rejectUnauthorized: true,
    minVersion: 'TLSv1.3',
    ...(isIP(tlsServerName) === 0 ? { servername: tlsServerName } : {}),
  });
  await new Promise<void>((resolve, reject) => {
    const onSecureConnect = (): void => {
      if (!socket.authorized) {
        reject(new Error(`Certificado TLS não autorizado: ${socket.authorizationError ?? 'causa desconhecida'}`));
        socket.destroy();
        return;
      }
      socket.off('error', onError);
      resolve();
    };
    const onError = (error: Error): void => {
      socket.off('secureConnect', onSecureConnect);
      socket.destroy();
      reject(error);
    };
    socket.once('secureConnect', onSecureConnect);
    socket.once('error', onError);
  });
  return socket;
}

export function abrirNavegador(url: string): void {
  const command = process.platform === 'win32'
    ? 'rundll32.exe'
    : process.platform === 'darwin'
      ? 'open'
      : 'xdg-open';
  const args = process.platform === 'win32'
    ? ['url.dll,FileProtocolHandler', url]
    : [url];
  const browser = spawn(command, args, {
    detached: true,
    stdio: 'ignore',
    windowsHide: true,
  });
  browser.once('error', (error) => {
    console.warn(`Não foi possível abrir o navegador (${error.message}). Acesse manualmente: ${url}`);
  });
  browser.once('exit', (code) => {
    if (code !== 0 && code !== null) {
      console.warn(`O navegador terminou com código ${code}. Acesse manualmente: ${url}`);
    }
  });
  browser.unref();
}

export async function* linhasDeEntrada(): AsyncGenerator<string> {
  let buffer = Buffer.alloc(0);
  for await (const chunk of process.stdin) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    buffer = Buffer.concat([buffer, bytes]);
    let newline = buffer.indexOf(0x0a);
    while (newline >= 0) {
      let line = buffer.subarray(0, newline);
      if (line.at(-1) === 0x0d) line = line.subarray(0, line.length - 1);
      yield line.toString('utf8');
      buffer = buffer.subarray(newline + 1);
      newline = buffer.indexOf(0x0a);
    }
  }
  if (buffer.length > 0) yield buffer.toString('utf8');
}

export function mensagemErro(error: unknown): string {
  return error instanceof Error ? error.message : 'erro desconhecido';
}
