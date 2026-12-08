import { isUtf8 } from 'node:buffer';
import type { Socket } from 'node:net';

import { codificarFrame, escreverTcp, LeitorTcp } from './framing.js';

export class CanalSeguro {
  constructor(
    private readonly socket: Socket,
    private readonly leitor: LeitorTcp,
  ) {}

  async enviarJson(json: string): Promise<void> {
    const framed = codificarFrame(Buffer.from(json, 'utf8'));
    try {
      await escreverTcp(this.socket, framed);
    } catch (error) {
      this.socket.destroy();
      throw error;
    }
  }

  async receberJson(): Promise<string | null> {
    const payload = await this.leitor.lerFrame();
    if (payload === null) return null;
    if (!isUtf8(payload)) {
      throw new Error('Payload do servidor não é UTF-8 válido');
    }
    return payload.toString('utf8');
  }
}
