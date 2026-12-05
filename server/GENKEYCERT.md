# Mensageria
Servidor de mensageria com TLS e OAuth2.0 com OIDC


## Gerando cert e skey com ACME:

**Baixando o ACME:**

```sh
curl https://get.acme.sh | sh
```

Para conseguir registrar um cert valido com lets encrypt, tive que registrar um subdominio em https://www.duckdns.org/

A partir disso gerei os certificados x509 e a chave com o ACME

```sh
~/.acme.sh/acme.sh --issue --dns dns_duckdns -d mensageriat3.duckdns.org --server letsencrypt
```

Explicando:
| Argumento | Significado |
|---|---|
| ~/.acme.sh/acme.sh | script que vai gerar o certificado usando o protocolo ACME |
| --issue | Diz que queremos solicitar a emissão de um certificado |
| --dns dns_duckdns | Esse argumento informa qual mecanismo de validação queremos utilizar, (dns, usando o plugin dns_duckdns) |
| -d mensageriat3.duckdns.org | Diz o domínio que vamos usar |
| --server letsencrypt | Qual servidor ACME vamos utilizar (Let's Encrypt) |

> Obs: O Plugin dns_duckdns exige a variável de ambiente `DuckDNS_Token` 

O DuckDNS_Token é o token do subdominio que o duckdns fornece no painel de controle dele. Você pode exportar esse token pro env com:
```sh
export DuckDNS_Token="TOKEN"
```

Assim o acme.sh deve funcionar tranquilamente.

## Setando os certs e chave no projeto

De uma maneira simples, simplesmente adicione ao seu projeto a chave privada `*.key` e o `fullchain.cer`. O fullchain contem todos os certificados da sua aplicação e das CAs intermediárias e o *.key é a sua chave privada, nunca compartilhe ela.


Testando conexão: openssl s_client -connect localhost:9000 -quiet