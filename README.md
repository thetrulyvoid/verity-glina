# Verity Glina

Verificador para o investidor conferir, em poucos segundos, se um link, uma mensagem ou uma carteira aparece no registro oficial fictício da Glina. O mesmo registro é a base do laboratório de segurança local.

Hacklab Glina 2026, Desafio 10. **Dados 100% fictícios. Não use em produção.**

## Problema

Um canal falso se parece com o oficial: o domínio muda uma letra, a mensagem cita um endereço conhecido, a carteira não é a da lista. A pessoa precisa de uma resposta curta, e o sistema que publica essa lista precisa nascer protegido.

## Ideia

O Registro Oficial Glina (fictício) assina uma lista de domínios, carteiras e canais, com versão, validade e revogação. O hash dessa lista pode ser publicado na Sepolia. O site “Isto é oficial?” consulta a API. A Lina explica o resultado em português simples: ela ensina, não recomenda investimento e não inventa regra.

Nesta fase o verificador compara com um registro de exemplo em arquivo. A publicação na testnet já tem contrato, teste e script de deploy. A conferência on-chain da assinatura fica para a fase seguinte.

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

Contrato, na pasta `contracts/`:

```bash
npm test -w @verity/contracts
npm run deploy:sepolia -w @verity/contracts
```

O deploy lê `SEPOLIA_RPC_URL` e `SEPOLIA_PRIVATE_KEY` do `.env` da raiz. Os valores de exemplo são falsos e o script não imprime a chave.

Laboratório, só na máquina local:

```bash
docker compose -f lab/docker-compose.yml up --build
npm run load -w @verity/lab
```

## Arquitetura

```text
site Astro  -->  POST /verify  -->  API Express
                                      |-- registro de exemplo
                                      |-- SQLite (estrutura pronta)
                                      '-- hash canônico em @verity/shared

RegistroOficial.sol  -- versão, hash, validade, revogação
                      -- AccessControl, papel PUBLISHER_ROLE
```

O hash é `keccak256` do JSON canônico, sem o campo `signature`.

## Testes

```bash
npm run lint
npm run typecheck
npm test
npm run build
```

`npm test` cobre o pacote compartilhado, a API (Vitest e supertest) e o contrato (Hardhat). O CI no GitHub Actions repete lint, typecheck e testes.

## Limitações

- A resposta vem do arquivo de exemplo, não de um evento da Sepolia.
- A assinatura do arquivo não é conferida. A resposta inclui essa ressalva.
- A heurística de domínio parecido é simples: distância de edição 1, troca de caracteres confundíveis ou um domínio oficial contido em outro.
- Uma mensagem só é “reconhecida” se o texto inteiro for igual a um canal ativo.
- `/admin` é um esqueleto. Sem token, responde que está desligado.
- Carteira, incidente e o laboratório com falhas ainda são placeholders.
- Não há código deliberadamente vulnerável nesta linha. Isso fica para a branch `lab/vulnerable`, que não deve ser publicada.

## Fontes

- Enunciado fictício do Hacklab Glina 2026, Desafio 10.
- Hardhat 3 e o toolbox com viem.
- OpenZeppelin Contracts 5, `AccessControl`.
- viem, para o hash `keccak256` e a leitura do contrato nos testes.
- Práticas comuns de API HTTP: cabeçalhos do Helmet, limite de taxa, limite de corpo e log sem segredo.

## Dependências

Monorepo npm. Versões fixadas, sem `^` nem `~`. TypeScript 6.0.3 é a estável mais nova aceita pelo `typescript-eslint` (o 7.0 ainda não entra no intervalo do plugin). Node dos tipos acompanha o Node 24 local, não o `@types/node` 26.

Principais: Astro, Express, better-sqlite3, Helmet, express-rate-limit, Zod, argon2, Hardhat, OpenZeppelin, viem, Vitest, supertest, autocannon, ESLint e Prettier.

## Uso de IA

- Ferramenta: Cursor, com o modelo Grok 4.7, na Fase 1.
- Contribuição: scaffolding do monorepo, esqueleto da API, do site, do contrato, dos testes, da documentação e do CI.
- O time revisa os textos, os dados fictícios e as decisões de desenho antes da entrega. A Lina não deve ganhar frase que o time não tenha lido.

## Licença

MIT. Veja `LICENSE`.
