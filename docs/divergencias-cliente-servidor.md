# Divergências entre cliente, servidor e especificação do TP4

Este registro descreve as diferenças encontradas ao alinhar `/client` com o comportamento implementado em `/server/src`. O servidor atual é a referência de protocolo para o cliente.

## Ajustes feitos pelo cliente

- O cliente estabelece TLS 1.3, recebe a URL OAuth terminada em newline, abre o navegador e aguarda o frame `connection_success`.
- O servidor agora termina a URL com `\n`. Antes, a URL era enviada como bytes sem tamanho ou delimitador, obrigando o cliente a adivinhar o fim da transmissão por timeout.
- Depois da confirmação, o cliente envia os 32 bytes crus da chave pública X25519, como espera `core.rs`.
- Mensagens de aplicação são JSON UTF-8 em frames com prefixo de 4 bytes, sem cifrar o envelope inteiro. O TLS protege o transporte e a cifra AES-GCM continua aplicada ao conteúdo E2E entre clientes.
- O cliente aceita IDs de sessão no formato Base64URL SHA-256 gerado pelo servidor, além de UUIDs usados pelo cliente legado.
- Ao detectar EOF/erro de leitura, o servidor remove a sessão e envia `user_exit` aos demais clientes. O cliente envia o fechamento TLS e encerra sua leitura local ao executar `/quit`.

## Divergências que permanecem

### OAuth: token enviado pelo cliente versus callback no servidor

As seções 3.2 e 4.1 de `trabalho-pratico-4.md` descrevem o cliente enviando um ID Token ao servidor. O servidor implementa Authorization Code + PKCE: envia a URL ao cliente, recebe `code` e `state` no callback HTTP, troca o código por tokens e valida o ID Token no próprio servidor. O ID Token não é enviado pelo socket de mensageria.

### Handshake criptográfico

A seção 4.1 do documento descreve o envio de `client_id + pk_C` pelo cliente e o retorno de `pk_S + assinatura + salt_srv` pelo servidor. O servidor atual gera o ID da conexão, envia `connection_success` depois do callback OAuth e, em seguida, lê somente 32 bytes crus da chave pública do cliente. Ele não envia chave X25519, assinatura RSA ou salt nesse handshake. As chaves dos clientes são distribuídas por mensagens de controle `new_user`.

### Identificadores de sessão

O documento descreve `client_id` como UUIDv4. O servidor atual gera o identificador codificando em Base64URL, sem padding, o SHA-256 de bytes aleatórios. O cliente preserva o texto do ID para roteamento e usa uma representação determinística de 16 bytes, derivada do ID, para a derivação E2E entre clientes.

### TLS 1.3

O servidor configura TLS com o builder padrão do `rustls`, sem restringir explicitamente as versões de protocolo a TLS 1.3. O cliente exige TLS 1.3; portanto, o servidor precisa confirmar ou configurar explicitamente essa restrição para garantir que a exigência do documento seja satisfeita.

### Callback OAuth para clientes remotos

O servidor fixa o redirect URI em `http://localhost:8000/callback` e o webserver escuta em `0.0.0.0:8000`. Quando o navegador está em outra máquina, `localhost` aponta para a máquina do cliente, não para o servidor, e o callback não chega ao processo OAuth. Além disso, o callback usa HTTP. Para suportar clientes remotos, o servidor precisa de um redirect URI publicamente acessível e HTTPS, configurado também no Google OAuth; isso normalmente requer domínio e proxy/certificado TLS para o callback.

Para a execução local prevista atualmente, `localhost` aponta para a máquina correta e esse callback funciona. O cliente conecta em `127.0.0.1:9000`, mas valida TLS com o nome fixo `mensageriat3.duckdns.org`, que corresponde ao certificado atual. Se o host, a porta ou o certificado mudarem, atualize as constantes no início de `client/index.ts`; o cliente não recebe esses valores por argumentos ou variáveis de ambiente.

### Erros ou cancelamento do OAuth

Se o Google retornar erro ou o usuário cancelar, `routes.rs` serve uma página de erro, mas não sinaliza a falha pela conexão TLS pendente. `handle_connection` continua aguardando a autenticação e o cliente continua aguardando `connection_success`. O servidor precisa propagar o resultado do callback (sucesso ou erro) à conexão e expirar/limpar autenticações pendentes.
