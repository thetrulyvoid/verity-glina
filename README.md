# Verity Glina

Verificador para o investidor conferir, em poucos segundos, se um link, uma mensagem ou uma carteira aparece no registro oficial fictício da Glina. O mesmo registro é a base do laboratório de segurança local.

Hacklab Glina 2026, Desafio 10. **Dados 100% fictícios. Não use em produção.**

## Problema

Um canal falso se parece com o oficial: o domínio muda uma letra, a mensagem cita um endereço conhecido, a carteira não é a da lista. A pessoa precisa de uma resposta curta, e o sistema que publica essa lista precisa nascer protegido.

## Ideia

O Registro Oficial Glina (fictício) assina uma lista de domínios, carteiras e canais, com versão, validade e revogação. O site “Isto é oficial?” consulta a API. A Lina explica o resultado em português simples: ela ensina, não recomenda investimento e não inventa regra.

As regras fechadas estão em [`docs/protocolo.md`](docs/protocolo.md) e na página `/protocolo`. Há dois papéis além do administrador: quem assina a lista (`SIGNER_ROLE`) e quem grava o hash (`PUBLISHER_ROLE`). O contrato guarda versão, hash, validade e assinante. A lista fica fora da cadeia.

Nesta fase a consulta compara com o arquivo de exemplo. O operador já consegue assinar essa lista, gravar a versão no SQLite e publicar o hash na rede simulada do Hardhat. O deploy da Sepolia só implanta o contrato.

## Como rodar

Requisitos: Node.js 24, npm 11.

```bash
cp .env.example .env
npm install
npm run dev:api
npm run dev:site
```

- API: http://127.0.0.1:3000
- Site: http://127.0.0.1:4321

O site chama `PUBLIC_API_URL` (padrão `http://127.0.0.1:3000`). A API só aceita origem `http://127.0.0.1:4321` e `http://localhost:4321`.

A consulta responde só `recognized`, `not_recognized` ou `cannot_confirm`. No arquivo de exemplo, `glina.example` é reconhecido e `antigo.glina.example` está revogado. Uma mensagem só é reconhecida se o texto inteiro for um canal ativo.

### Operador

```bash
npm run publish:local
```

O comando lê `apps/api/data/sample-registry.json`. `REGISTRY_FILE` aponta para outra lista, no formato do protocolo, com ou sem assinatura. O script assina de novo com `SIGNER_PRIVATE_KEY`. Se essa variável não estiver no `.env`, usa a chave fictícia `0x0000…0001`. O campo `signer` da lista tem de ser o endereço dessa chave.

A versão vai para o SQLite da API (`DATABASE_PATH`, relativo a `apps/api`, padrão `data/verity.db`). O hash vai para um `RegistroOficial` novo na rede simulada. Quem publica é a primeira conta dessa rede. Se o assinante ainda não tem `SIGNER_ROLE`, o script concede o papel antes da transação.

O endereço do contrato existe só enquanto o processo está aberto. O script não imprime a chave e não fala com a Sepolia. Uma versão já gravada com outro hash interrompe o fluxo antes da transação. O mesmo hash é publicado de novo, porque cada execução cria um contrato vazio, e o banco mantém a linha que já tinha.

### Sepolia

```bash
npm run deploy:sepolia -w @verity/contracts
```

O deploy lê `SEPOLIA_RPC_URL` e `SEPOLIA_PRIVATE_KEY` do `.env` da raiz. Os valores de exemplo são falsos e o script não imprime a chave. Ele só implanta o contrato. A publicação na Sepolia espera uma URL e uma chave de teste de verdade.

### Laboratório

Só na máquina local:

```bash
docker compose -f lab/docker-compose.yml up --build
npm run load -w @verity/lab
```

## Arquitetura

```text
site Astro  -->  POST /verify  -->  API Express
                                      |-- registro de exemplo (a consulta usa este arquivo)
                                      |-- SQLite registry_snapshots
                                      '-- @verity/shared (hash, assinatura, veredito)

publish:local
  lê a lista -> assina -> confere a versão no SQLite
  -> RegistroOficial.publish(versão, hash, validade, signer)
  -> grava a versão

RegistroOficial.sol
  AccessControl: administrador, SIGNER_ROLE, PUBLISHER_ROLE
  na cadeia: versão, hash, validade, signer, revogação da versão
```

O hash é `keccak256` do JSON canônico, sem o campo `signature`. A assinatura é EIP-191 sobre esses 32 bytes.

## Testes

```bash
npm run lint
npm run typecheck
npm test
npm run build
```

`npm test` cobre o pacote compartilhado (schema, hash e protocolo), a API (Vitest e supertest, inclusive o fluxo de publicar com uma cadeia falsa) e o contrato (Hardhat, inclusive o hash assinado lido em `latest()`). O CI no GitHub Actions repete lint, typecheck e testes.

## Limitações

- A resposta da consulta vem do arquivo de exemplo. Ela ainda traz a ressalva de que a assinatura não foi conferida.
- A heurística de domínio parecido é simples: distância de edição 1, troca de caracteres confundíveis ou um domínio oficial contido em outro.
- Uma mensagem só é reconhecida se o texto inteiro for igual a um canal ativo.
- Publicar é o script local na rede simulada. `/admin` continua um esqueleto. Sem token, responde que está desligado.
- Carteira, incidente e o laboratório com falhas ainda são placeholders.
- Não há código deliberadamente vulnerável nesta linha. Isso fica para a branch `lab/vulnerable`, que não deve ser publicada.

## Fontes

- Enunciado fictício do Hacklab Glina 2026, Desafio 10.
- Hardhat 3 e o toolbox com viem.
- OpenZeppelin Contracts 5, `AccessControl`.
- viem, para o hash `keccak256`, a assinatura e a leitura do contrato nos testes.
- Práticas comuns de API HTTP: cabeçalhos do Helmet, limite de taxa, limite de corpo e log sem segredo.

## Dependências

Monorepo npm. Versões fixadas, sem `^` nem `~`. TypeScript 6.0.3 é a estável mais nova aceita pelo `typescript-eslint` (o 7.0 ainda não entra no intervalo do plugin). Node dos tipos acompanha o Node 24 local, não o `@types/node` 26.

Principais: Astro, Express, better-sqlite3, Helmet, express-rate-limit, Zod, argon2, Hardhat, OpenZeppelin, viem, Vitest, supertest, autocannon, ESLint e Prettier.

## Uso de IA

- Ferramenta: Cursor, com o modelo Grok 4.7.
- Fase 1: scaffolding do monorepo, esqueleto da API, do site, do contrato, dos testes, da documentação e do CI.
- Em seguida: fechamento do protocolo (papéis, assinatura, hash e as duas revogações) e o fluxo do operador que grava a versão e publica o hash na rede simulada.
- O time revisa os textos, os dados fictícios e as decisões de desenho antes da entrega. A Lina não deve ganhar frase que o time não tenha lido.

## Licença

MIT. Veja `LICENSE`.
