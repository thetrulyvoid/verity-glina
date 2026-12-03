# Decisões de Arquitetura e Stack — Verity4Glina

Este documento registra as decisões arquiteturais do **Verity4Glina** (Hacklab Glina 2026 — Desafio 10), os trade-offs analisados e o motivo de cada escolha técnica para garantir **segurança por construção, testabilidade determinística e manutenibilidade**.

---

## 1. Visão Geral (Arquitetura em Camadas e Isolamento)

```mermaid
flowchart LR
  User["Investidor / Operador"] -->|"HTTPS / Localhost"| Site["apps/site (Astro)"]
  Site -->|"Client-Side SHA-256 + Forense (Zero Upload)"| Site
  Site -->|"JSON + Zod Contract"| Api["apps/api (NestJS Modular)"]
  Shared["packages/shared (Zod + EIP-712 + Heurísticas + Lina)"] -.->|"Fonte Única de Verdade"| Site
  Shared -.-> Api
  Shared -.-> Contracts["contracts/ (Solidity + Hardhat + viem)"]
  Api -->|"viem RPC"| Contracts
  Api -->|"SQLite WAL"| Db[("verity.db")]
  Lab["lab/ (Docker 127.0.0.1 isolado)"] -->|"Alvo Vulnerável :4001 vs Blindado :4002"| LabReport["relatorio-laboratorio.md"]
```

---

## 2. Por que migramos de Express puro para **NestJS** (`apps/api`)

Na Fase 1 (scaffolding inicial), a API nasceu como um único arquivo Express (`app.ts` + `verify-service.ts`). Ao evoluir para 8 domínios distintos (Verificação Anti-Phishing, Registro On-Chain, Selos EIP-712, Firewall Web3, Lina, Mini-SIEM, War Room e Admin), manter Express puro traria acoplamento implícito e repetição de middleware.

| Critério | Express Puro | NestJS Modular (Escolha Adotada) |
| --- | --- | --- |
| **Organização & SRP** | Rotas e serviços tendem a crescer em arquivos monolíticos | Módulos coesos (`VerifyModule`, `SealsModule`, `WalletModule`, `SiemModule`, `IncidentModule`, `ChainModule`, `AdminModule`) com fronteiras claras |
| **Inversão de Dependência (DIP)** | Injeção manual via parâmetros/closures | Container DI nativo com tokens (`APP_OPTIONS`, `DATABASE_CONN`, `LINA_NARRATOR`), permitindo trocar implementações sem alterar consumidores |
| **Segurança Transversal** | Fácil esquecer um middleware em rota nova | `APP_GUARD` (`ThrottlerGuard`), `APP_FILTER` (`HttpErrorFilter`), `AdminGuard` e `ZodValidationPipe` aplicados de forma uniforme |
| **Documentação & Contratos** | Exige montagem manual de OpenAPI | `@nestjs/swagger` gera `/docs` e OpenAPI automaticamente junto à API |
| **Testabilidade** | Subir instância manual com mocks ad-hoc | Bootstrap isolado em memória via `createApp` + `supertest` + injeção explícita via `@Inject(...)` |

> **Nota para o time:** Caso exista alguma branch antiga ainda em Express, **não faça merge direto na `main`**. Migre apenas as regras de negócio puras para o respectivo módulo NestJS em `apps/api/src/` e mantenha os contratos Zod em `packages/shared/`.

---

## 3. Fonte Única de Verdade (`packages/shared` com Zod + TypeScript Estrito)

- **Decisão:** Todos os schemas de entrada/saída, canonicalização `keccak256`, assinatura/verificação EIP-712, heurísticas anti-phishing, parser forense de PDF/áudio e decodificador Web3 residem em `@verity/shared`.
- **Por quê:** Garante **zero drift** entre API NestJS, Frontend Astro, scripts de contrato Hardhat e suíte de CI. A validação estrita (`z.strictObject`) rejeita campos extras antes de atingir lógica de negócio ou banco de dados.

---

## 4. Segurança e Privacidade por Construção

### 4.1 Forense de PDF e Áudio 100% Client-Side
- **Decisão:** O cálculo de `SHA-256` (Web Crypto API) e a inspeção de metadados (`/JavaScript`, `/OpenAction`, `/ModDate`, tags ID3/RIFF/MP4, blocos **C2PA/JUMBF**) acontecem **inteiramente no navegador** (`packages/shared/src/forensics.ts`). Apenas o hash `SHA-256` vai à API.
- **Por quê:** Elimina risco de vazamento de documentos financeiros sensíveis do investidor e reduz superfície de ataque de upload no servidor principal.

### 4.2 Isolamento Absoluto do Laboratório (`lab/vulnerable-app` vs `lab/hardened-app`)
- **Decisão:** `apps/api` permanece sem o código frágil. O sistema fictício fica em `lab/vulnerable-app` e `lab/hardened-app`. A suíte sem EVM usa portas efêmeras em `127.0.0.1`. `:4001` e `:4002` existem só no Docker opcional. `POST /publish` envia `publish(version, registryHash, validUntil, signer)` ao `RegistroOficial` do nó local e só então grava uma cópia em `chain_log`.
- **Por quê:** A suíte sem EVM reproduz falhas locais e não prova escrita on-chain. XSS e path traversal são provas separadas. A rajada do `autocannon` mostra um limite de taxa curto. A prova de publicação é `lab/chain-suite.mjs`: sobe o Hardhat em `127.0.0.1`, implanta o contrato, mede `latest()` e encerra o nó. A API e o `npm run publish:local` continuam sendo o caminho do registro da demo, em outra porta de nó quando a demo está no ar.

### 4.3 Banco Local (`better-sqlite3` com WAL + `Argon2id` + `timingSafeEqual`)
- **Decisão:** SQLite embarcado com `journal_mode = WAL` e `foreign_keys = ON`, senhas com `Argon2id`, comparação de tokens com `timingSafeEqual` sobre hash SHA-256 e logger que redige chaves sensíveis (`password`, `token`, `document`, `privateKey`, `seed`).
- **Por quê:** Zero dependência de serviços externos frágeis na demo, leitura concorrente rápida, resistência a timing attacks e zero vazamento acidental em logs.

---

## 5. Web3 Híbrida (`viem` + Hardhat Local + Sepolia)

- **Decisão:** `viem` como única biblioteca Web3 (no browser, na API e nos testes Hardhat), com contrato [`RegistroOficial.sol`](../contracts/contracts/RegistroOficial.sol) (`AccessControl`, `PUBLISHER_ROLE`, `publish`, `revoke`) e mocks (`MockGlinaUSD` com `ERC20Permit`, `MockGlinaVault`, `MockDrainer`).
- **Por quê:** `npm run demo:live` sobe um nó local (`127.0.0.1:8545`). O script `deploy:sepolia` existe e não foi executado numa rede pública. A carteira da API decodifica a chamada. Com RPC, `eth_call` indica se a chamada foi aceita. `buildWalletStateDiff` usa 10 ETH e 10000 gUSD fixos. A leitura do estado real antes e depois continua pendente.

---

## 6. Frontend Astro (`apps/site`) — "Security Command Center"

- **Decisão:** Astro com páginas estáticas (`output: "static"`) + JavaScript mínimo focado apenas nas interações de API, Web Crypto e QR Code SVG offline (`qrcode`).
- **Por quê:** Carregamento instantâneo (essencial para a promessa de **verificação em 10 segundos**), acessibilidade nativa (`pt-BR`, foco por teclado, contraste AA/AAA) e renderização 100% segura contra XSS usando `createElement` + `textContent` (nunca `innerHTML` com dados externos).

---

## 7. Motor Determinístico da Lina + Gates DevSecOps

- **Lina Determinística (DIP via `LinaNarratorPort`):** Garante zero alucinação, resposta imediata, respeito estrito às regras (*nunca recomenda investimento* e *nunca diz "seguro" ou "golpe comprovado"*) e 100% de cobertura por testes em CI.
- **DevSecOps em `.github/workflows/`:** Todo push/PR valida automaticamente lint, typecheck (`astro check` + `tsc` + Hardhat), benchmark anti-phishing de 40 casos (`FPR <= 5%`, `Recall >= 90%`), invariantes de segurança e a suíte Red vs Blue + DDoS (`autocannon`).
