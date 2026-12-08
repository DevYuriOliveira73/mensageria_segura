# Mensageria

Servidor de mensageria escrito em Rust. Esta versão usa uma conexão TCP protegida por TLS e autenticação OAuth 2.0 com OpenID Connect.

O formato das mensagens é compatível com o protocolo da versão anterior. Como o TLS já garante confidencialidade, integridade e autenticação do transporte, esta especificação não define criptografia adicional entre cliente e servidor.

> Estado atual: a implementação aceita e encaminha mensagens no formato JSON da versão anterior. A confirmação de conexão e a notificação `new_user` estão implementadas; outros controles descritos adiante ainda são futuros.

## Índice

1. [Arquitetura atual](#1-arquitetura-atual)
2. [Pré-requisitos e configuração](#2-pré-requisitos-e-configuração)
3. [Conexão segura e autenticação](#3-conexão-segura-e-autenticação)
4. [Requisitos para envio de mensagens](#4-requisitos-para-envio-de-mensagens)
5. [Encaminhamento pelo servidor](#5-encaminhamento-pelo-servidor)
6. [Mensagens de controle futuras](#6-mensagens-de-controle-futuras)
7. [Estado de implementação](#7-estado-de-implementação)

---

## 1. Arquitetura atual

A aplicação possui dois serviços em execução:

| Serviço | Porta | Responsabilidade |
|---|---:|---|
| Servidor de mensageria | `9000/TCP` | Conexão TLS e encaminhamento das mensagens |
| Servidor OAuth | `8000/TCP` | Recebimento do callback do Google |

O fluxo principal é composto por:

1. Conexão TCP;
2. Negociação TLS;
3. Autenticação OAuth 2.0 com OpenID Connect;
4. Associação da identidade autenticada à conexão;
5. Envio e encaminhamento de mensagens.

A arquitetura do código está organizada em:

```text
src/
├── auth/
│   └── oauth/       # Google OIDC, PKCE, state, nonce e transações
├── core/
│   ├── core.rs      # Inicialização TLS e aceitação de conexões
│   ├── session.rs   # Registro das sessões autenticadas
│   ├── global_reader.rs
│   └── dispatcher.rs
└── webserver/
    ├── webserver.rs # Servidor HTTP do callback
    └── routes.rs
```

---

## 2. Pré-requisitos e configuração

### 2.1. Requisitos

- Rust e Cargo;
- Certificado X.509 válido;
- Chave privada correspondente ao certificado;
- Projeto OAuth no Google;
- `CLIENT_ID` e `CLIENT_SECRET` definidos no ambiente;
- Callback configurado como `http://localhost:8000/callback`.

### 2.2. Variáveis de ambiente

Crie um arquivo `.env` na raiz do projeto:

```dotenv
CLIENT_ID=seu_client_id
CLIENT_SECRET=seu_client_secret
```

O arquivo `.env` e os arquivos `*.key` são ignorados pelo Git.

### 2.3. Certificado e chave

Na configuração atual, o servidor procura os seguintes arquivos na raiz do projeto:

```text
mensageriat3.cer
mensageriat3_skey.key
```

O primeiro deve conter o certificado ou a cadeia completa de certificados; o segundo deve conter a chave privada.

O procedimento usado para gerar um certificado com ACME.sh, incluindo Let's Encrypt e DuckDNS, está descrito em [GENKEYCERT.md](GENKEYCERT.md).

### 2.4. Execução

```sh
cargo run
```

O servidor começa a aceitar conexões TLS na porta `9000` e recebe o callback OAuth na porta `8000`.

---

## 3. Conexão segura e autenticação

### 3.1. TLS obrigatório

Toda conexão com o servidor de mensageria deve usar TLS. Conexões TCP sem TLS não fazem parte da interface suportada.

O servidor usa o TLS configurado em `tokio-rustls` e expõe o serviço na porta `9000`.

Exemplo de teste:

```sh
openssl s_client -connect localhost:9000 -quiet
```

O certificado deve corresponder ao hostname utilizado pelo cliente. Em ambiente local, a cadeia e a confiança do certificado devem ser configuradas conforme o cenário de desenvolvimento.

### 3.2. OAuth 2.0 com OpenID Connect

Após estabelecer a conexão TLS, o cliente recebe do servidor uma URL de autorização do Google.
Na implementação atual, essa URL é enviada como uma linha UTF-8 terminada em newline. Depois da autenticação, as mensagens usam frames com prefixo de tamanho de 4 bytes.

O processo utiliza:

- Authorization Code Flow;
- OpenID Connect;
- scopes `openid`, `email` e `profile`;
- PKCE com `S256`;
- `state` para correlacionar a transação;
- `nonce` para validar o ID token;
- tempo máximo de dez minutos para a transação.

O callback recebe `code` e `state` em:

```text
http://localhost:8000/callback
```

Apenas uma sessão que concluiu a autenticação deve ser registrada no servidor e receber permissão para enviar mensagens.

### 3.3. Identidade da sessão

Após a autenticação, o servidor associa à conexão:

- identificador da conexão;
- subject do Google;
- email, quando disponível;
- status de verificação do email;
- nome, quando disponível.

O `sender_id` usado nas mensagens deve representar o identificador da sessão autenticada e não um valor escolhido pelo cliente.

---

## 4. Requisitos para envio de mensagens

### 4.1. Transportes e codificação

Os dados trafegam dentro da sessão TLS.

Cada mensagem enviada pelo cliente deve:

- ser um objeto JSON válido;
- ser codificado em UTF-8;
- preservar os nomes dos campos definidos abaixo;
- ser precedido por um prefixo de tamanho;
- usar o encaminhamento pelo `recipient_id`.

Os campos binários da especificação legada continuam sendo representados como strings, preferencialmente em Base64:

- `nonce`;
- `ciphertext`.

No formato legado, esses campos podem representar dados binários; na implementação atual baseada em TLS, o servidor não os interpreta.

### 4.2. Enquadramento TCP

O servidor utiliza a seguinte estrutura de enquadramento:

```text
tcp_frame_len (4 bytes, big-endian)
+ payload JSON (tcp_frame_len bytes)
```

| Campo | Tamanho | Descrição |
|---|---:|---|
| `tcp_frame_len` | 4 bytes | Quantidade de bytes do payload JSON que se segue |
| `payload` | Variável | Objeto JSON completo codificado em UTF-8 |

Exemplo conceitual:

```text
00 00 00 83
{"sender_id":"...","recipient_id":"..."}
```

O cliente deve enviar o tamanho exato do JSON em bytes. O servidor não deve considerar bytes além do tamanho declarado como parte da mensagem atual.

### 4.3. Estrutura da mensagem

O envelope compatível com a versão anterior é:

```json
{
  "sender_id": "id_da_sessao_autenticada",
  "recipient_id": "id_da_sessao_destinataria",
  "seq_no": 0,
  "nonce": "",
  "ciphertext": "conteudo da mensagem"
}
```

| Campo | Tipo | Obrigatório | Descrição |
|---|---|---:|---|
| `sender_id` | string | Sim | Identificador da sessão autenticada que originou a mensagem |
| `recipient_id` | string | Sim | Identificador da sessão autenticada de destino |
| `seq_no` | inteiro sem sinal | Sim | Número sequencial atribuído pelo remetente |
| `nonce` | string | Sim | Campo legado; Base64 quando houver dado binário |
| `ciphertext` | string | Sim | Conteúdo da mensagem compatível com o formato anterior |

### 4.4. Regras do cliente

Antes de enviar uma mensagem, o cliente deve:

1. concluir a autenticação OAuth;
2. obter o identificador da própria sessão;
3. obter o identificador da sessão destinatária;
4. produzir o JSON completo;
5. codificar o JSON em UTF-8;
6. usar o tamanho do JSON em bytes no prefixo de quatro bytes;
7. enviar o prefixo e o JSON pela mesma conexão TLS;
8. manter um `seq_no` compatível e crescente.

O campo `sender_id` não deve ser usado para assumir uma identidade sem validação pelo servidor.

### 4.5. Contador sequencial

O campo `seq_no` é obrigatório no formato legado.

A implementação futura pode validar ou rejeitar mensagens com:

- contador negativo;
- contador duplicado;
- contador fora da ordem esperada;
- `sender_id` incompatível com a sessão autenticada.

Enquanto essa validação não estiver disponível, os clientes devem manter um contador monotonicamente crescente por sessão para preservar compatibilidade.

### 4.6. Exemplo de fluxo

```text
Cliente -> Servidor:
    estabelecer TCP
    negociar TLS
    receber URL de autenticação
    concluir OAuth
    aguardar associação da sessão
    enviar pacote JSON enquadrado

Servidor -> Destinatário:
    validar o envelope
    localizar recipient_id no registro de sessões
    encaminhar o pacote JSON sem alterar os campos
```

---

## 5. Encaminhamento pelo servidor

O servidor recebe o payload JSON no canal de leitura global e faz o encaminhamento pelo `recipient_id`.

Requisitos do encaminhamento:

- o `recipient_id` deve existir no registro de sessões;
- o servidor não altera os campos da mensagem;
- o servidor envia ao `writer` da sessão correspondente;
- o pacote enviado ao destinatário deve continuar usando o mesmo formato JSON e prefixo de tamanho;
- mensagens direcionadas a destinatários desconhecidos não são entregues.

### 5.1. Exemplo de encaminhamento

```json
{
  "sender_id": "usuario_a",
  "recipient_id": "usuario_b",
  "seq_no": 0,
  "nonce": "",
  "ciphertext": "Olá"
}
```

Esse conteúdo deve chegar ao usuário `usuario_b` dentro da sessão TLS dele. Os campos enviados pelo servidor devem permanecer compatíveis com o envelope recebido.

---

## 6. Mensagens de controle futuras

As mensagens de controle ainda não fazem parte da implementação atual, mas o formato legado deverá ser mantido para não quebrar clientes.

### 6.1. Envelope

Uma mensagem de controle deve usar o mesmo envelope de uma mensagem comum:

```json
{
  "sender_id": "servidor",
  "recipient_id": "id_da_sessao_destinataria",
  "seq_no": 0,
  "nonce": "",
  "ciphertext": "{\"info\":\"tipo_da_mensagem\",\"data\":[]}",
  "control": true
}
```

Valores previstos:

| Valor | Significado |
|---|---|
| `false` ou ausente | Mensagem comum |
| `true` | Mensagem de controle do servidor |

### 6.2. Conteúdo

O conteúdo armazenado em `ciphertext` deverá representar o seguinte JSON quando uma mensagem de controle estiver ativada:

```json
{
  "info": "tipo_de_mensagem",
  "data": []
}
```

### 6.3. Tipos legados

#### `connection_success`

Confirma ao cliente que a autenticação OAuth foi concluída. Esta mensagem é enviada somente à conexão que iniciou a autenticação. Após recebê-la, o cliente ainda deve enviar sua chave pública X25519 de 32 bytes para que a sessão seja registrada.

```json
{
  "info": "connection_success",
  "data": [
    "client_id"
  ]
}
```

`client_id` é o identificador da conexão autenticada.

#### `new_user`

Notifica os clientes sobre um novo usuário.

```json
{
  "info": "new_user",
  "data": [
    "client_id",
    "pk_C"
  ]
}
```

| Elemento | Descrição |
|---|---|
| `client_id` | Identificador da nova sessão |
| `pk_C` | Chave pública legada X25519, quando aplicável |

#### `user_exit`

Notifica os clientes sobre a saída de um usuário.

```json
{
  "info": "user_exit",
  "data": [
    "client_id"
  ]
}
```

| Elemento | Descrição |
|---|---|
| `client_id` | Identificador da sessão encerrada |

#### `server_alert`

Notifica o cliente sobre um erro no encaminhamento.

```json
{
  "info": "server_alert",
  "data": [
    "mensagem de alerta do servidor"
  ]
}
```

`connection_success`, `new_user` e `user_exit` estão implementados. Quando o leitor TLS detecta EOF ou erro de leitura, o servidor remove a sessão do registro e envia `user_exit` aos demais clientes. `server_alert` permanece requisito futuro.

---

## 7. Estado de implementação

Implementado nesta revisão:

- servidor TLS na porta `9000`;
- OAuth 2.0 com Google OIDC;
- Authorization Code Flow;
- PKCE;
- state e nonce;
- registro básico de sessões autenticadas;
- controles `connection_success` e `new_user`;
- leitura de payloads com prefixo de quatro bytes;
- parseamento e encaminhamento de JSON pelo `recipient_id`.

Ainda não implementado ou incompleto:

- validação do `sender_id` contra o usuário autenticado;
- validação do `seq_no`;
- descoberta completa de usuários;
- mensagens `user_exit` e `server_alert`;
- detecção e encerramento robusto de desconexões;
- leitura confiável de frames TCP independentes de limites de leitura;
- validação explícita dos campos do envelope;
- geração e distribuição de identificadores públicos aos clientes recém-conectados.

Ao continuar a implementação, os novos recursos devem preservar a estrutura de mensagem descrita acima e não introduzir outra criptografia de aplicação além do TLS.
