import argparse
import json
import socket
import ssl
import threading

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519


MAX_FRAME_SIZE = 1024 * 1024


def recv_exact(connection, size):
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def recv_frame(connection):
    header = recv_exact(connection, 4)
    if header is None:
        return None

    frame_size = int.from_bytes(header, "big")
    if frame_size == 0 or frame_size > MAX_FRAME_SIZE:
        raise ValueError(f"Tamanho de frame invalido: {frame_size}")

    return recv_exact(connection, frame_size)


def encode_frame(message):
    payload = json.dumps(message, ensure_ascii=False).encode("utf-8")
    return len(payload).to_bytes(4, "big") + payload


def recv_initial_data(connection):
    # O servidor envia a URL OAuth sem framing; uma pausa curta encerra a leitura.
    chunks = []
    connection.settimeout(0.5)
    try:
        while True:
            try:
                chunk = connection.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        connection.settimeout(None)
    return b"".join(chunks)


def receive_messages(connection, stopped):
    try:
        while not stopped.is_set():
            payload = recv_frame(connection)
            if payload is None:
                print("\nServidor encerrou a conexao.")
                stopped.set()
                return
            print(f"\n[recebido] {payload.decode('utf-8', errors='replace')}", flush=True)
    except OSError as error:
        if not stopped.is_set():
            print(f"\nErro ao receber dados: {error}")
        stopped.set()


def authenticate_and_register(connection):
    initial_data = recv_initial_data(connection)
    if not initial_data:
        raise ConnectionError("Servidor fechou antes de enviar a URL OAuth.")

    print("URL OAuth recebida:")
    print(initial_data.decode("utf-8", errors="replace"))
    input("Conclua a autenticacao no navegador e pressione Enter aqui...")

    payload = recv_frame(connection)
    if payload is None:
        raise ConnectionError("Servidor encerrou antes da confirmacao de conexao.")

    print(f"[recebido] {payload.decode('utf-8', errors='replace')}", flush=True)
    envelope = json.loads(payload)
    control = json.loads(envelope["ciphertext"])
    if control.get("info") != "connection_success" or not control.get("data"):
        raise ValueError("Resposta do servidor nao contem connection_success.")

    client_id = control["data"][0]
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    connection.sendall(public_key)
    print(f"Chave publica X25519 enviada; client_id: {client_id}")
    return client_id


def send_messages(connection, client_id, stopped):
    seq_no = 0
    print("Envie: /send <recipient_id> <texto>  |  /quit para sair")
    print("O texto vai no campo ciphertext sem criptografia, para teste do roteamento.")

    while not stopped.is_set():
        try:
            command = input("> ")
        except EOFError:
            break

        if command.strip() == "/quit":
            break
        if not command.startswith("/send "):
            print("Comando invalido. Use /send <recipient_id> <texto> ou /quit.")
            continue

        parts = command.split(maxsplit=2)
        if len(parts) != 3:
            print("Uso: /send <recipient_id> <texto>")
            continue

        message = {
            "sender_id": client_id,
            "recipient_id": parts[1],
            "seq_no": seq_no,
            "nonce": "",
            "ciphertext": parts[2],
            "control": False,
        }
        connection.sendall(encode_frame(message))
        seq_no += 1


def main():
    parser = argparse.ArgumentParser(
        description="Cliente TLS simples para testar o servidor de mensageria."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Host do servidor.")
    parser.add_argument("--port", type=int, default=9000, help="Porta TLS.")
    parser.add_argument("--cafile", help="Certificado CA/certificado do servidor PEM.")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Desativa a validacao do certificado (somente para testes locais).",
    )
    args = parser.parse_args()

    context = ssl.create_default_context(cafile=args.cafile)
    if args.insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((args.host, args.port)) as raw_connection:
        with context.wrap_socket(raw_connection, server_hostname=args.host) as connection:
            client_id = authenticate_and_register(connection)
            stopped = threading.Event()
            receiver = threading.Thread(
                target=receive_messages,
                args=(connection, stopped),
                daemon=True,
            )
            receiver.start()
            try:
                send_messages(connection, client_id, stopped)
            finally:
                stopped.set()


if __name__ == "__main__":
    main()
