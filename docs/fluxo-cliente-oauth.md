# Fluxo da aplicação e do cliente

Este documento descreve o comportamento implementado atualmente em `client/` e
`server/src/`.

## Diagrama de sequência

```mermaid
sequenceDiagram
    autonumber
    actor Usuario
    participant Cliente as Cliente CLI
    participant TCP as Servidor TCP/TLS
    participant OAuth as OAuthManager
    participant Navegador
    participant Google as Google OAuth/OIDC
    participant Callback as Callback HTTP
    participant Peers as Outros clientes

    Cliente->>TCP: Abre conexão TLS e valida certificado
    TCP->>OAuth: begin_authentication(connection_id)
    OAuth->>OAuth: Gera state, nonce e verifier PKCE
    OAuth->>OAuth: Guarda transação associada à conexão
    OAuth-->>TCP: URL de autorização (challenge S256)
    TCP-->>Cliente: URL OAuth terminada em newline
    Cliente->>Cliente: Valida host, HTTPS e parâmetros OAuth
    Cliente->>Navegador: Abre a URL
    Navegador->>Google: Solicita autorização (openid, email, profile)
    Google->>Usuario: Solicita login/consentimento
    Usuario-->>Google: Autentica e autoriza
    Google-->>Navegador: Redirect para callback com code e state
    Navegador->>Callback: GET /callback com code e state
    Callback->>OAuth: complete_authentication(code, state)
    OAuth->>OAuth: Consome state e recupera verifier/nonce
    OAuth->>Google: Troca code por tokens usando verifier PKCE
    Google-->>OAuth: Tokens, incluindo ID Token
    OAuth->>OAuth: Valida ID Token e nonce, extrai sub/email/nome
    OAuth-->>Callback: Usuário autenticado (claims)
    Callback-->>TCP: Encaminha usuário autenticado à conexão pendente
    Callback-->>Navegador: Página de sucesso
    TCP-->>Cliente: Frame connection_success com client_id
    Cliente->>Cliente: Gera par de chaves X25519
    Cliente->>TCP: Chave pública (32 bytes)
    TCP->>TCP: Registra sessão, email, google_sub e chave pública
    TCP-->>Cliente: Controle new_user com ID/chave pública dos peers
    TCP-->>Peers: Controle new_user para anunciar o cliente

    opt Envio de mensagem E2E
        Cliente->>Cliente: Deriva chaves do peer e cifra com AES-128-GCM
        Cliente->>TCP: Envelope JSON em frame (destinatário, nonce, ciphertext)
        TCP-->>Peers: Encaminha o envelope sem decifrar
        Peers->>Peers: Valida envelope e decifra com a chave do peer
    end
```

## O que acontece no OAuth

1. O cliente abre primeiro uma conexão TLS com o servidor. O servidor cria um
   `connection_id` e pede ao `OAuthManager` uma URL de autorização.
2. O `OAuthManager` cria uma transação OAuth com `state`, `nonce` e o verifier
   PKCE. A transação fica guardada no servidor e associada à conexão pendente.
   A URL inclui o challenge S256, os escopos `openid`, `email` e `profile` e o
   redirect URI `http://localhost:8000/callback`.
3. O cliente recebe a URL como uma linha de texto, valida se é HTTPS e se o host
   é `accounts.google.com`, e tenta abri-la no navegador. Se não conseguir,
   orienta a pessoa a acessá-la manualmente.
4. Após a autorização, o Google redireciona o navegador ao callback HTTP do
   servidor com `code` e `state`. O servidor consome o `state`, troca o código
   por tokens usando o verifier PKCE e valida o ID Token com o verifier OIDC e
   o `nonce` da transação.
5. O servidor exige um email verificado, extrai as claims e encaminha os dados
   autenticados para a conexão TCP pendente. Em `connection_success`, envia o
   ID da conexão e o objeto `auth` ao cliente pela conexão TLS; depois registra
   a sessão ao receber a chave pública X25519 do cliente.

### O cliente armazena um objeto `auth`?

Sim. Depois de o servidor validar o ID Token e confirmar que o email está
verificado, o cliente recebe e mantém em memória o objeto:

```ts
auth = {
  id_token: "...",
  email: "...",
  google_sub: "..."
}
```

O ID Token é enviado apenas ao cliente daquela conexão TLS; não é registrado em
logs nem persistido em disco pelo cliente. O servidor também mantém o email e o
`google_sub` na sessão. O cliente mantém o `client_id`, as chaves e `auth` no
objeto de sessão retornado pelo handshake.

## Partes do cliente

| Parte | Responsabilidade |
| --- | --- |
| [`client/index.ts`](../client/index.ts) | Ponto de entrada. Conecta, executa o handshake, inicializa o canal e o recebimento de mensagens, processa comandos e fecha o socket ao sair. |
| [`client/application/runtime.ts`](../client/application/runtime.ts) | Abre conexão TLS 1.3 com validação do certificado, tenta abrir o navegador e lê comandos do terminal. |
| [`client/communication/handshake.ts`](../client/communication/handshake.ts) | Lê e valida a URL OAuth; depois valida `connection_success`, gera o par X25519 e envia a chave pública ao servidor. |
| [`client/communication/framing.ts`](../client/communication/framing.ts) | Lê linhas e frames TCP. Frames de aplicação usam prefixo de tamanho de 4 bytes, em big-endian. |
| [`client/communication/canal.ts`](../client/communication/canal.ts) | Envia e recebe payloads JSON pelo socket, usando o framing. |
| [`client/application/mensagens/comandos.ts`](../client/application/mensagens/comandos.ts) | Implementa `/help`, `/peers` e `/msg <client_id> <mensagem>`. |
| [`client/application/mensagens/recepcao.ts`](../client/application/mensagens/recepcao.ts) | Recebe envelopes, confere o destinatário e separa mensagens de controles. |
| [`client/application/mensagens/controles.ts`](../client/application/mensagens/controles.ts) | Atualiza os peers ao receber `new_user` e `user_exit`; deriva as chaves E2E ao obter a chave pública de um peer. |
| [`client/cryptography/keys.ts`](../client/cryptography/keys.ts) e [`client/cryptography/e2e-cipher.ts`](../client/cryptography/e2e-cipher.ts) | Geram/derivam chaves por par e cifram/decifram mensagens com AES-128-GCM. |

O TLS protege o transporte entre cada cliente e o servidor. A cifra AES-GCM é
aplicada à mensagem entre peers; o servidor encaminha o envelope sem decifrar o
conteúdo E2E.

## Observações sobre o fluxo atual

- O cliente inicia o TLS antes da autenticação e fica aguardando a confirmação
  OAuth na mesma conexão.
- A URL de autorização chega terminada em newline; a confirmação e as mensagens
  seguintes usam frames com prefixo de 4 bytes.
- O callback está configurado como `http://localhost:8000/callback`. Assim, o
  navegador precisa conseguir alcançar o processo de callback nessa máquina.
- Em caso de erro ou cancelamento OAuth, o callback exibe a página de erro; no
  código atual, essa falha não é propagada explicitamente para a conexão TCP que
  espera por `connection_success`.
