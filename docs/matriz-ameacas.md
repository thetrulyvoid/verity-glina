# Matriz de ameaças

Esqueleto. Cenário fictício. Sem procedimento de ataque.

## Atores

| Ator                            | O que quer                                                         |
| ------------------------------- | ------------------------------------------------------------------ |
| Investidor                      | Saber, em poucos segundos, se um canal está na lista vigente.      |
| Operador do registro            | Publicar e revogar versões sem perder a chave de publicação.       |
| Pessoa que imita um canal       | Fazer um domínio, uma mensagem ou uma carteira parecerem oficiais. |
| Pessoa que invade o atualizador | Publicar um hash que não corresponde à lista verdadeira.           |

## Ativos

- A lista oficial e o hash publicado.
- A chave que possui `PUBLISHER_ROLE`.
- O site “Isto é oficial?” e a API `/verify`.
- O esboço de administração em `/admin`.
- A cópia local do laboratório e o banco SQLite.

## Entradas

| Entrada        | O que atravessa              | Nota desta fase                                                |
| -------------- | ---------------------------- | -------------------------------------------------------------- |
| `POST /verify` | Texto colado pelo investidor | Validado, corpo limitado, taxa limitada.                       |
| `GET /health`  | Consulta de vida             | Não revela caminho nem segredo.                                |
| `/admin`       | Operação futura              | Desligado sem token. Com token, responde que ainda não existe. |
| RPC da Sepolia | Deploy e publicação          | URL e chave só no `.env`, fora do Git.                         |
| Docker local   | API de laboratório           | Publicado apenas em `127.0.0.1`.                               |

## TODO

- Marcar impacto e probabilidade com o time.
- Ligar cada linha ao teste que a cobre, quando o teste existir.
- Revisar de novo antes de abrir a branch do laboratório.
