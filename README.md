# Verity4Glina

**Plataforma de Defesa Anti-Golpe, Firewall Web3 Pré-Assinatura e Laboratório Red Team vs Blue Team.**

Hacklab Glina 2026 — **Desafio 10: "Não caia no golpe nem deixe invadir" (Nível Difícil)**.  
> **Aviso:** Cenário e dados 100% fictícios. O laboratório vulnerável roda exclusivamente em `127.0.0.1` via Docker local para demonstração controlada. **Não use em produção.**

---

## 1. O Problema e a Tese Vencedora

Golpes modernos no mercado financeiro e Web3 atacam **três frentes simultâneas**:

1. **Engenharia Social & Impersonation**: perfis falsos, links com troca de letras (homógrafos/typosquatting), mensagens longas de WhatsApp misturando canais reais com falsos, **PDFs com logo adulterados** e **áudios/ligações com voz clonada por IA**. O investidor precisa de uma resposta confiável em **10 segundos**.
2. **Assinaturas Maliciosas (Wallet Drainers)**: sites clonados induzem a assinatura de `approve` ilimitado, `setApprovalForAll`, `Permit` (EIP-2612) ou `Permit2`. A carteira exibe bytes técnicos sem explicar em português o que sairá da conta.
3. **O Elo Fraco Fora da Blockchain**: a blockchain é imutável, mas o sistema comum que a atualiza (login, painel admin, upload de documentos, banco SQLite, API) pode ser invadido via SQLi, XSS, senhas fracas, segredos vazados, falhas de autorização ou derrubado por DDoS — fazendo o próprio sistema publicar dados falsos na rede.

### Como o Verity4Glina resolve as 3 frentes de ponta a ponta

As regras formais estão em [`docs/protocolo.md`](docs/protocolo.md) e na página `/protocolo`. O contrato `RegistroOficial.sol` separa administrador, quem assina a lista (`SIGNER_ROLE`) e quem publica o hash on-chain (`PUBLISHER_ROLE`), guardando versão, hash, validade e assinante enquanto a lista assinada fica fora da cadeia.

- **Verificação em 10 Segundos + Selo Criptográfico Anti-Golpe**:
  - Conferência de **domínios, carteiras, canais, comunicados assinados (EIP-712)** e **mensagens longas de WhatsApp/Telegram** (extração automática de links, carteiras, handles e códigos).
  - **Handshake Anti-Deepfake (Código de Sessão Dinâmico)**: código/QR com validade curta assinado criptograficamente para o investidor validar um assessor ao vivo durante uma ligação ou conversa.
  - **Auditoria Forense Client-Side de PDFs e Áudios (Zero Upload)**: calcula `SHA-256` via Web Crypto API no navegador contra o registro oficial assinado **e inspeciona metadados forenses** (PDF: `/Producer`, `/Creator`, `/Author`, datas de criação/modificação, scripts embutidos `/JS`/`/JavaScript`/`/OpenAction`/`/Launch`; Áudio: tags ID3/RIFF/MP4, assinaturas de encoders/sintetizadores e presença de manifesto C2PA/JUMBF) sem enviar o arquivo sensível ao servidor.
  - **Widget / Bookmarklet Multicanal** para checagem instantânea de qualquer página ou texto selecionado.
- **Firewall Web3 Pré-Assinatura ("Raio-X da Carteira" + Lina)**:
  - Decodifica calldata (`approve`, `setApprovalForAll`, `transferFrom`, `multicall`, chamadas desconhecidas) e **mensagens tipadas EIP-712 (`Permit`, `Permit2`, ordens off-chain)**.
  - Executa **Simulação EVM real** em nó local Hardhat/Anvil mostrando diff visual **Saldo Antes → Saldo Depois** e **Permissões Antes → Permissões Depois**.
  - **Lina (Assistente Educativa)**: classifica o risco (`baixo`, `atenção`, `perigo`) com justificativa auditável e traduz o impacto em 1–2 frases calmas em português, usando **motor determinístico testável em CI** (zero alucinação, sem recomendar investimentos), com gancho opcional para enriquecimento via LLM controlado por feature flag.
- **Arena Red Team vs Blue Team + Mini-SIEM + War Room de 30 Minutos**:
  - Sistema fictício próprio (**"Portal do Atualizador Glina"**: login, painel admin, envio de documentos, SQLite e rotina que grava na blockchain) em **dois containers locais espelhados em `127.0.0.1`** (`lab/vulnerable-app` vs `lab/hardened-app`), mantendo a API principal (`apps/api`) 100% blindada.
  - **Suíte automatizada de exploits + teste de carga/DDoS (`autocannon`)** provando matematicamente cada falha no alvo vulnerável e o bloqueio completo no alvo blindado.
  - **Mini-SIEM em tempo real** que detecta tentativas suspeitas (burst 429, SQLi/XSS payloads, brute-force, falha de assinatura, tentativa de publicação não autorizada) e aciona alertas no **War Room Interativo de 30 Minutos**, conectado ao botão real de **Kill-Switch / Revogação on-chain (`revoke()`)**.
- **Benchmark Científico Anti-Phishing ao Vivo**:
  - Dataset versionado de casos legítimos vs golpes (homógrafos Unicode/IDN, typosquatting, brand impersonation, engenharia social, drainers, PDFs adulterados) exibindo **matriz de confusão, precisão, recall e taxa de falsos positivos** no painel e travado por gate no CI.

---

## 2. Arquitetura Alvo

```text
                       ┌───────────────────────────────────────────────────────┐
                       │      apps/site (Astro - Security Command Center)      │
                       │  / (10s Verify + File Forensic + Session Handshake)   │
                       │  /carteira (Tx Firewall + EVM Diff + Lina)            │
                       │  /laboratorio (Red vs Blue Arena + DDoS + Metrics)    │
                       │  /incidente (War Room 30m + Mini-SIEM + Kill-Switch)  │
                       │  /protocolo (Trust Chain + Benchmark + Bookmarklet)   │
                       └──────────────────────────┬────────────────────────────┘
                                                  │ HTTP JSON (CORS estrito + Zod)
                                                  ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                       apps/api (NestJS Modular - 100% Blindada)                        │
│  Helmet • @nestjs/throttler • ZodValidationPipe • OpenAPI/Swagger • Logger Redigido    │
│                                                                                        │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌────────────────────────────────┐ │
│  │ VerifyModule │ │ SealsModule  │ │ RegistryMod  │ │      WalletFirewallModule      │ │
│  │ Heurísticas  │ │ EIP-712 Msg  │ │ Assinatura + │ │ ABI + EIP-712 + EVM Simulation │ │
│  │ Extrator Msg │ │ Handshake QR │ │ Sync OnChain │ │ Diff Saldo/Permissões + Risco  │ │
│  │ Benchmark FP │ │ Hash PDF/Aud │ │ SQLite WAL   │ │                                │ │
│  └──────────────┘ └──────────────┘ └──────┬───────┘ └───────────────┬────────────────┘ │
│  ┌──────────────┐ ┌──────────────┐ ┌──────┴───────┐ ┌───────────────┴────────────────┐ │
│  │  LinaModule  │ │  SiemModule  │ │ IncidentMod  │ │          AdminModule           │ │
│  │ Determiníst. │ │ Audit Stream │ │ Playbook 30m │ │ Argon2id + Sessão + RBAC +     │ │
│  │ + Flag LLM   │ │ Anomaly Rule │ │ Kill-Switch  │ │ Publicação/Revogação On-Chain  │ │
│  └──────────────┘ └──────────────┘ └──────────────┘ └────────────────────────────────┘ │
└───────────────────────────────┬──────────────────────────────┬─────────────────────────┘
                                │ viem RPC                     │
                                ▼                              ▼
            ┌────────────────────────────────────┐   ┌───────────────────────────────────┐
            │     contracts/ (Hardhat + Viem)    │   │   lab/ (Docker isolado 127.0.0.1) │
            │  • Nó local Hardhat/Anvil (Demo)   │   │  • lab/vulnerable-app (:4001)     │
            │  • Sepolia Testnet (via .env)      │   │  • lab/hardened-app   (:4002)     │
            │  • RegistroOficial.sol (RBAC,      │   │  • Portal do Atualizador Glina    │
            │    publish, revoke, validUntil)    │   │  • Suite Red Team + DDoS Load     │
            │  • Contratos mock ERC20/NFT p/ sim │   │  • Relatório Automático JSON/MD   │
            └────────────────────────────────────┘   └───────────────────────────────────┘
```

### Contratos de Dados Compartilhados (`packages/shared`)
Todo payload entre API NestJS, Frontend Astro, Scripts de Contrato e Laboratório é validado por **schemas Zod estritos** em `@verity/shared` (fonte única de verdade):
- `SignedRegistry`, `RegistryEntry` (estendido com `artifact_hash`, `advisor_key`, `communique`)
- `VerifyRequest`, `VerifyResponse` (`recognized` | `not_recognized` | `cannot_confirm` + `extractedEntities` + `heuristics` + `linaExplanation` + `onChainProof`)
- `FileForensicResult` (client-side SHA-256 + metadados PDF/Áudio + flags de risco)
- `SessionHandshakeChallenge` & `SessionHandshakeVerification`
- `WalletInspectRequest`, `WalletInspectResponse` (função decodificada, parâmetros, EIP-712, `stateDiff` antes/depois, `riskLevel`: `low` | `attention` | `danger`, `linaSummary`)
- `SiemEvent`, `IncidentTimelineState`, `BenchmarkReport`

---

## 3. Mapa de Workspaces (Ownership para Execução Paralela por Agentes)

| Workspace / Diretório | Responsabilidade | Stack Principal | Pode rodar em paralelo com |
| --- | --- | --- | --- |
| `packages/shared` | Schemas Zod, canonicalização `keccak256`, utilitários EIP-712, heurísticas puras, motor determinístico da Lina, parser forense de metadados | TypeScript 6, Zod, viem, Vitest | Base para demais workspaces |
| `contracts` | `RegistroOficial.sol`, mocks ERC-20/ERC-721/Permit para simulação EVM, deploy local (Anvil/Hardhat) e Sepolia | Solidity, Hardhat 3, OpenZeppelin 5, viem | `lab`, `docs` |
| `apps/api` | API NestJS modular (Verify, Registry, Seals, WalletFirewall, Lina, Siem, Incident, Admin), SQLite WAL, OpenAPI | NestJS, TypeScript, better-sqlite3, Argon2, Helmet, Throttler, Vitest/Supertest | `contracts`, `lab` (após contratos em `shared`) |
| `apps/site` | Interface Astro "Security Command Center", mobile-first, acessível, auditoria client-side PDF/Áudio, Raio-X Web3, War Room e Arena Lab | Astro, CSS Design System, TypeScript, Web Crypto API | `lab`, `docs` (após contratos OpenAPI/`shared`) |
| `lab` | Par espelhado `lab/vulnerable-app` vs `lab/hardened-app` (Docker `127.0.0.1`), suíte de exploits Red Team, teste DDoS (`autocannon`), gerador de relatório | Docker Compose, Node.js/TypeScript, SQLite, autocannon, Vitest | `apps/site`, `contracts` |
| `docs` | Protocolo de verificação, Playbook Operacional de 30 min, Matriz de Ameaças, Relatório do Laboratório, Dataset sintético de benchmark | Markdown, JSON | Qualquer fase |

---

## 4. Plano Mestre de Desenvolvimento Voltado a Agentes de IA (`/plan`)

Este plano foi desenhado para ser executado de forma **incremental, verificável e paralelizável por agentes de IA**. Cada fase tem **escopo fechado**, **entregáveis explícitos** e **Quality Gates executáveis** (nenhuma fase é considerada concluída sem todos os gates verdes).

### Estado Atual do Repositório
- **Fase 1 (Base & Scaffolding):** `✅ Concluída` — Monorepo npm, `@verity/shared`, `RegistroOficial.sol`, docs e CI.
- **Fase 2 (NestJS + EIP-712 Real):** `✅ Concluída` — API migrada para NestJS modular (`apps/api`) e assinatura EIP-712 real.
- **Fase 3 (Anti-Phishing + Forense Client-Side + Anti-Deepfake + Benchmark):** `✅ Concluída` — 40 casos no benchmark (`FPR = 0%`, `Recall = 100%`), auditoria local PDF/áudio sem upload e Handshake dinâmico 120s.
- **Fase 4 (Firewall Web3 + EVM Local + Sepolia):** `✅ Concluída` — Decodificador ABI/EIP-712, simulação Antes vs Depois e mocks Solidity (`MockGlinaUSD`, `MockGlinaVault`, `MockDrainer`).
- **Fase 5 (Laboratório Red vs Blue + DDoS):** `✅ Concluída` — 6 falhas reproduzidas em `lab/vulnerable-app` (`:4001`) e 100% bloqueadas em `lab/hardened-app` (`:4002`), com teste `autocannon`.
- **Fase 6 (Mini-SIEM + War Room 30m):** `✅ Concluída` — Alertas de anomalia, playbook interativo de 30 minutos e Kill-Switch autenticado.
- **Fase 7 (Astro Security Command Center):** `✅ Concluída` — 5 páginas completas mobile-first e acessíveis (`/` , `/carteira`, `/laboratorio`, `/incidente`, `/protocolo`).
- **Fase 8 (Integração Final & Gates):** `✅ Concluída` — Pipeline `npm run demo:check` e documentação operacional completos.

---

### Fase 2 — Contratos de Dados, Criptografia Real e Migração da API para NestJS
**Objetivo:** Substituir o esqueleto Express por uma **API NestJS modular** 100% blindada, com verificação criptográfica real (assinatura ECDSA/EIP-712 + validação on-chain) e contratos completos no `@verity/shared`.

**Tarefas para o Agente:**
1. **`packages/shared`**:
   - Estender schemas em `registry.ts` e `response.ts` para suportar: entradas de `domain`, `wallet`, `channel`, `communique`, `artifact_hash` (PDF/áudio), `advisor`; provas de verificação (`signatureValid`, `onChainMatch`, `revokedOnChain`); schemas de `WalletInspect`, `SessionHandshake`, `FileForensic`, `SiemEvent`, `IncidentState` e `BenchmarkReport`.
   - Implementar assinatura e verificação **EIP-712** determinística (com `viem`) para o Registro Oficial, Comunicados Oficiais e Códigos de Sessão de Assessores.
   - Gerar um `sample-registry.json` com assinatura EIP-712 **realmente válida** usando uma chave fictícia de teste (Hardhat account #0, explicitamente marcada como chave de desenvolvimento/fictícia).
2. **`apps/api` (Migração Express → NestJS)**:
   - Migrar `apps/api` para **NestJS** (`@nestjs/core`, `@nestjs/common`, `@nestjs/platform-express`, `@nestjs/throttler`, `@nestjs/swagger`) mantendo versões npm exatas (sem `^` ou `~`).
   - Configurar segurança base global: `helmet`, `app.disable("x-powered-by")`, limite de payload (`16kb`), CORS por allowlist, `ThrottlerGuard`, `ZodValidationPipe` global, filtro de exceções sem vazar stack/caminhos e `LoggerService` redigido (nunca loga senha, token, documento, semente ou chave privada).
   - Criar estrutura modular: `HealthModule`, `RegistryModule`, `VerifyModule`, `SealsModule`, `WalletFirewallModule`, `LinaModule`, `SiemModule`, `IncidentModule`, `AdminModule`.
   - Expor especificação OpenAPI em `/docs-json` (em dev/test) para consumo e validação automática por agentes e frontend.
   - Migrar todos os testes existentes (`health`, `verify`, `passwords`, `logger`) + adicionar testes de verificação real de assinatura EIP-712 e validação contra versão revogada/expirada.

**Quality Gates da Fase 2:**
- `npm run lint && npm run typecheck && npm test && npm run build` passando 100%.
- `POST /verify` recusa registro com assinatura adulterada (`cannot_confirm`) e reconhece assinatura válida.
- Zero referência residual a Express standalone no `apps/api/src/main.ts` (somente NestJS bootstrap).

---

### Fase 3 — Motor Anti-Phishing Avançado, Selos Anti-Deepfake, Forense Client-Side e Benchmark
**Objetivo:** Superar o requisito de verificação em 10 segundos cobrindo texto, links, carteiras, mensagens longas, ligações (deepfake) e arquivos (PDF/áudio), com precisão medida cientificamente.

**Tarefas para o Agente:**
1. **Heurísticas Anti-Phishing + Extrator Multicanal (`packages/shared` + `VerifyModule`)**:
   - Normalização Unicode NFKC + detecção de **homógrafos IDN / punycode** (cirílico, grego, caracteres confundíveis), distância de Damerau-Levenshtein, brand-in-subdomain/path (`glina.example.suporte-seguro.invalid`), TLDs suspeitos e encurtadores.
   - **Extrator de Mensagens Longas** (WhatsApp/Telegram/E-mail): extrai automaticamente todas as URLs, endereços `0x...`, `@handles`, telefones e códigos de comunicado de um texto colado, classifica cada entidade contra o registro e detecta **padrões de engenharia social** (urgência artificial, pedido de seed phrase/token/PIX imediato, promessa de rendimento garantido, mistura de canal oficial + link falso).
2. **Selo Criptográfico & Handshake Anti-Deepfake (`SealsModule`)**:
   - `POST /seals/communiques/verify`: verifica comunicados oficiais assinados em EIP-712 (código curto + texto + assinatura + status de revogação).
   - `POST /seals/session/challenge` e `POST /seals/session/verify`: protocolo de **Código de Sessão Dinâmico** (janela curta, ex.: 120s, assinado pelo assessor autorizado) para o investidor validar quem está do outro lado de uma ligação ou áudio.
   - `POST /seals/artifacts/verify`: recebe **apenas o hash `SHA-256`** (nunca o arquivo) + resumo opcional de metadados anônimos e confirma se corresponde a um PDF/áudio oficial publicado pela Glina.
3. **Analisador Forense Client-Side de PDF e Áudio (`packages/shared/src/forensics`)**:
   - Parser leve e puro em TypeScript (funciona em Node para testes e no Browser com `ArrayBuffer` + Web Crypto `SHA-256` — **zero upload de arquivo**):
     - **PDF**: extrai `/Producer`, `/Creator`, `/Author`, `/Title`, `/CreationDate`, `/ModDate`, verifica divergência de edição posterior, detecta objetos ativos perigosos (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/URI` suspeitos) e presença de assinatura digital/C2PA.
     - **Áudio (MP3/WAV/M4A/OGG)**: extrai cabeçalhos/tags (ID3v2, RIFF INFO, MP4 atoms), detecta assinaturas conhecidas de ferramentas de edição/síntese ou ausência de metadados de proveniência, e sinaliza busca de bloco **C2PA/JUMBF** (`jumb`/`c2pa`).
   - Sempre preserva a semântica do protocolo: nunca afirma "100% real" nem "100% IA" por metadado isolado; combina **prova criptográfica do hash oficial** (forte) com **sinais forenses explicados** (auxiliares).
4. **Motor da Lina (`LinaModule` + `packages/shared/src/lina`)**:
   - Motor determinístico baseado em templates auditáveis e revisáveis, traduzindo status, heurísticas e sinais forenses para português claro, calmo e educativo (1–2 frases + ação prática), sem recomendar investimentos e sem inventar regras.
   - Interface `LinaNarratorPort` com implementação padrão `DeterministicLinaNarrator` e gancho opcional `LlmLinaNarrator` atrás de `LINA_LLM_ENABLED=false` (desligado por padrão; com validação estrita de saída para impedir conselho financeiro ou quebra de regras).
5. **Suíte de Benchmark Anti-Phishing & Falsos Positivos**:
   - Expandir `docs/mensagens-sinteticas.json` para **pelo menos 40 casos balanceados** (20 legítimos realistas — incluindo edge cases que costumam gerar falso positivo — e 20 ataques variados).
   - Script e endpoint `GET /verify/benchmark` que roda o motor sobre o dataset e calcula **TP, TN, FP, FN, Precisão, Recall, F1 e Taxa de Falsos Positivos (FPR)**.

**Quality Gates da Fase 3:**
- Testes unitários de extração, homógrafos, PDF/Áudio forense (com fixtures sintéticas em `test/fixtures`) e Handshake EIP-712 passando.
- **Gate de Qualidade Anti-Phishing no CI**: `FPR <= 5%` e `Recall >= 90%` no dataset de benchmark.

---

### Fase 4 — Blockchain Híbrida (Hardhat/Anvil Local + Sepolia) e Firewall Web3 Pré-Assinatura
**Objetivo:** Conectar o verificador ao contrato `RegistroOficial.sol` de verdade e entregar o **Firewall Web3 com Simulação EVM Antes vs Depois**.

**Tarefas para o Agente:**
1. **Contratos & Ambiente EVM Determinístico (`contracts/`)**:
   - Manter `RegistroOficial.sol` (estendendo se necessário apenas com eventos/getters compatíveis ou suporte a `revoke` de emergência e registro de `communiqueRoot` sem quebrar testes existentes).
   - Criar contratos de demonstração Web3 para simulação local em `contracts/contracts/mocks/`: `MockGlinaUSD.sol` (ERC-20 + EIP-2612 `permit`), `MockGlinaVault.sol` (contrato oficial listado no registro) e `MockDrainer.sol` (contrato malicioso fictício não listado).
   - Script `npm run bootstrap:local -w @verity/contracts`: sobe/popula nó local Hardhat/Anvil, faz deploy de `RegistroOficial` + mocks, publica a versão 1 do registro assinado on-chain e grava os endereços locais em arquivo efêmero fora do Git.
   - Manter `deploy:sepolia` pronto e documentado via `.env` (sem dependência obrigatória durante a demo).
2. **Sincronização On-Chain na API (`RegistryModule`)**:
   - Ler `latest()`, `get(version)` e status de `revoked` do contrato via `viem` (`CHAIN_RPC_URL` apontando para Anvil local ou Sepolia).
   - Comparar o `keccak256` canônico do registro ativo com o `registryHash` on-chain e retornar `onChainProof` (`chainId`, `contractAddress`, `version`, `hashMatchesOnChain`, `revokedOnChain`, `validUntil`).
   - Se a versão estiver revogada on-chain ou o hash divergir, o verificador **imediatamente rebaixa para `cannot_confirm` / alerta de revogação**.
3. **Firewall Web3 Pré-Assinatura (`WalletFirewallModule`)**:
   - Endpoint `POST /wallet/inspect` aceitando:
     - **Transação EVM** (`from`, `to`, `value`, `data`, `chainId`) — decodifica assinatura da função e parâmetros (ERC-20 `approve`, `transfer`, `transferFrom`, `increaseAllowance`; ERC-721/1155 `setApprovalForAll`; `multicall` recursivo; `delegatecall`/unknown selector).
     - **Mensagem Tipada EIP-712** (`domain`, `primaryType`, `message`) — decodifica `Permit` (EIP-2612), `PermitSingle`/`PermitBatch` (Permit2) e assinaturas off-chain de transferência/ordem.
   - **Simulação EVM Real (Antes vs Depois)**:
     - Executa simulação determinística contra o nó local EVM (ou fallback estático anotado quando offline) comparando **Saldo Antes vs Depois** e **Allowance/Permissões Antes vs Depois**.
     - Cruza contrato-alvo e `spender` contra o **Registro Oficial Glina**.
   - **Classificação de Risco + Lina**:
     - Classifica em `low` (baixo), `attention` (atenção) ou `danger` (perigo) com motivos objetivos (ex.: aprovação ilimitada `MaxUint256`, `spender` fora do registro oficial, `setApprovalForAll(true)`, `Permit` com prazo longo, chamada não decodificável).
     - Gera resumo em 1–2 frases da **Lina** + tabela comparativa ("O que a carteira mostra em hex" vs "O que realmente vai acontecer").
   - Incluir catálogo de **6 cenários demonstráveis** (3 legítimos e 3 maliciosos, incluindo Permit drainer e approve ilimitado) com testes automatizados de classificação e zero falso positivo nos casos legítimos.

**Quality Gates da Fase 4:**
- `npm test -w @verity/contracts` verde (incluindo mocks).
- Testes de integração em `WalletFirewallModule` cobrindo os 6 cenários (legítimos + drainers) com simulação de diff Antes vs Depois.
- Teste comprovando que revogar a versão no contrato altera imediatamente a resposta de `POST /verify`.

---

### Fase 5 — Laboratório Red Team vs Blue Team (Sistema Fictício Próprio + Exploits + DDoS)
**Objetivo:** Construir e testar **exclusivamente na própria cópia local** o sistema fictício completo exigido pelo enunciado (login, painel admin, envio de documentos, banco SQLite e rotina que grava na blockchain), demonstrando cada falha, corrigindo-a e provando com testes automatizados.

**Política de Isolamento do Laboratório:**
- `apps/api` permanece **100% blindada** em todos os momentos.
- Todo código propositalmente vulnerável fica **confinado em `lab/vulnerable-app`**, com banner explícito `LABORATÓRIO LOCAL DE TREINO — NÃO USAR EM PRODUÇÃO`, publicado **exclusivamente em `127.0.0.1`** no `lab/docker-compose.yml` e nunca importado por `apps/*` ou `packages/*`.
- `lab/hardened-app` implementa exatamente as mesmas funcionalidades de negócio (**Portal do Atualizador Glina**), porém com todas as defesas aplicadas.

**As 6 Falhas Demonstradas, Corrigidas e Cobertas por Testes:**

| # | Gravidade | Falha no `lab/vulnerable-app` | Impacto Real (o que o invasor consegue) | Correção no `lab/hardened-app` | Prova Automatizada |
| --- | --- | --- | --- | --- | --- |
| 1 | **Crítica** | **SQL Injection** no login e busca de registros (concatenação direta de SQL) | Bypass de autenticação como admin e extração/alteração da base local antes da publicação | Prepared statements (`?`), validação Zod e princípio do menor privilégio | `lab/tests/sqli.test.ts` (explora `:4001`, falha bloqueado em `:4002`) |
| 2 | **Crítica** | **Quebra de Autorização + Segredo Exposto na Rotina On-Chain** (rota `/publish` sem verificação robusta de sessão/role/assinatura + chave/token vazando em resposta/log) | Invasor publica hash falso na blockchain sem quebrar a blockchain | RBAC estrito, sessões `HttpOnly`/`SameSite`, assinatura verificada, segredos só em env e logger redigido | `lab/tests/auth-onchain.test.ts` |
| 3 | **Alta** | **Senhas Fracas em Texto Plano / Sessão Previsível** | Comprometimento imediato de contas administrativas e sequestro de sessão | `Argon2id` (`passwords.ts`), política de senha forte, token criptográfico (`randomBytes(32)`) + comparação `timingSafeEqual` | `lab/tests/passwords-session.test.ts` |
| 4 | **Alta** | **Stored XSS + Upload Malicioso / Path Traversal** no envio de documentos (aceita SVG/HTML com `<script>` e nome de arquivo cru) | Execução de script na sessão do administrador (roubo de sessão/ação forçada) e sobrescrita de arquivos | Validação de magic bytes (PDF/PNG), nome aleatório UUID, storage fora da webroot, escape + CSP estrita | `lab/tests/upload-xss.test.ts` |
| 5 | **Alta** | **Falta de Rate Limit + Payload Sem Limite (DoS / Brute Force)** | Sobrecarga e indisponibilidade do serviço de verificação e brute-force ilimitado no login | Rate limit por janela/IP (`HTTP 429`), limite de corpo (`16kb`), timeout e backpressure | `lab/load.mjs` (`autocannon`) + `lab/tests/dos.test.ts` |
| 6 | **Média** | **Ausência de Monitoramento / Alerta de Incidente** | Ataques acontecem sem rastreabilidade e a empresa descobre tarde demais | Emissão de eventos para o Mini-SIEM com detecção de anomalias e disparo automático de alerta | `lab/tests/siem-alert.test.ts` |

**Entregáveis da Fase 5:**
- `lab/vulnerable-app` (`127.0.0.1:4001`) e `lab/hardened-app` (`127.0.0.1:4002`) no `lab/docker-compose.yml` (junto ao nó local Hardhat/Anvil opcional).
- Comando único `npm run lab:verify -w @verity/lab`: executa todos os exploits contra `:4001` (espera vulnerabilidade reproduzida) e contra `:4002` (espera 100% bloqueado), roda o teste de sobrecarga `autocannon` comprovando disponibilidade sob carga, e gera o relatório estruturado em `docs/relatorio-laboratorio.md` + `apps/api/data/lab-report.json` (consumido pela página `/laboratorio`).

**Quality Gates da Fase 5:**
- `npm run lab:verify -w @verity/lab` retorna código `0` (100% exploits reproduzidos no alvo vulnerável, 100% mitigados no alvo blindado, serviço blindado mantém resposta saudável sob carga com HTTP 429 ativo).
- `lab/load.mjs` continua recusando qualquer URL fora de `localhost`/`127.0.0.1`.

---

### Fase 6 — Mini-SIEM, Monitoramento em Tempo Real e War Room de 30 Minutos
**Objetivo:** Fechar o ciclo operacional: quando um golpe ou tentativa de invasão acontece, a empresa detecta em segundos e executa o protocolo de resposta dos primeiros 30 minutos com ação real on-chain.

**Tarefas para o Agente:**
1. **`SiemModule` (`apps/api`)**:
   - Registra eventos de segurança sanitizados no SQLite (`siem_events`: `rate_limit_exceeded`, `auth_failed`, `suspicious_payload`, `phishing_cluster_detected`, `invalid_registry_signature`, `emergency_revoke_triggered`).
   - Motor de regras de anomalia (ex.: >= 5 falhas de auth em 60s, pico de 429, tentativa de SQLi/XSS, cluster de consultas a domínio parecido) que promove eventos a **Alertas de Incidente** (`GET /siem/events`, `GET /siem/alerts`, stream SSE `GET /siem/stream` ou polling leve).
2. **`IncidentModule` + `AdminModule` (`apps/api`)**:
   - Playbook interativo estruturado nos **4 blocos dos primeiros 30 minutos**:
     - **0–5 min (Triagem & Contenção Imediata)**: confirmar IOC, isolar canal/conta, acionar **Kill-Switch (`POST /admin/registry/revoke`)** que revoga a versão/entrada no contrato e bloqueia sessões.
     - **5–15 min (Comunicação Assinada & Proteção ao Investidor)**: emitir **Comunicado Oficial Assinado (EIP-712)** alertando sobre o golpe e atualizar o Registro Oficial com o domínio/carteira malicioso marcado ou versão nova publicada.
     - **15–25 min (Forense & Bloqueio de Superfície)**: exportar trilha do Mini-SIEM, rotacionar credenciais afetadas, validar integridade do hash on-chain vs SQLite.
     - **25–30 min (Fechamento & Lições Aprendidas)**: adicionar novo caso ao dataset de benchmark anti-phishing para prevenir regressão.
   - Autenticação real do `/admin` com Argon2id + sessão segura + RBAC (substituindo o antigo esqueleto `501`).
3. **Documentação Operacional (`docs/`)**:
   - Corrigir e elevar `docs/roteiro-30min.md` para ser o **Playbook Real de Resposta da Empresa nos Primeiros 30 Minutos de um Golpe** (e criar `docs/roteiro-demo.md` separado para a apresentação da banca!).
   - Completar `docs/matriz-ameacas.md` com impacto, probabilidade e link direto para cada teste automatizado.
   - Atualizar `docs/protocolo.md` com EIP-712, Handshake de Sessão, Forense Client-Side e prova on-chain.

**Quality Gates da Fase 6:**
- Teste e2e provando: burst de requisições/ataque simulado → gera alerta no Mini-SIEM → operador autenticado aciona Kill-Switch → versão revogada no contrato local → `POST /verify` reflete a revogação imediatamente.

---

### Fase 7 — Interface "Security Command Center" em Astro (`apps/site`)
**Objetivo:** Transformar `apps/site` em uma experiência memorável, ultra-rápida, mobile-first e acessível (`pt-BR`, WCAG AA), onde qualquer jurado entende e testa o produto inteiro em segundos.

**Tarefas para o Agente:**
1. **Design System "Verity Command Center"**:
   - Visual limpo de alta confiança (contraste AA/AAA, foco visível por teclado, tipografia clara para dados técnicos/hashes, badges semânticos consistentes, responsivo mobile-first).
   - Componente da **Lina** aprimorado: tom calmo, claro, badge explícito *"Explicação educativa • Não é recomendação financeira"*.
2. **Páginas Completas (zero placeholders)**:
   - **`/` ("Isto é oficial?" — UX de 10 Segundos)**:
     - Abas rápidas: **Link / Carteira / Mensagem do WhatsApp** (com extração visual de cada entidade destacada), **Verificar PDF / Áudio (100% no navegador)** (drag-and-drop com `SHA-256` + raio-x de metadados forenses + status C2PA), **Validar Assessor em Ligação** (Código de Sessão Dinâmico / QR) e **Comunicado Assinado**.
     - Botões de "Testar exemplo" (legítimo, typosquatting, mensagem mista de golpe, PDF adulterado) para demonstração com 1 clique.
     - Selo de prova on-chain expansível (versão, hash `keccak256`, assinatura EIP-712, status na rede).
   - **`/carteira` (Firewall Web3 Pré-Assinatura)**:
     - Carregador de 1 clique dos 6 cenários (3 legítimos + 3 drainers: `approve` ilimitado, `setApprovalForAll`, `Permit` EIP-712) + input customizado de calldata/EIP-712.
     - Visualização lado a lado **"O que a carteira mostra (Hex)" vs "Tradução da Lina"** + tabela visual de **Saldo Antes → Depois** e **Permissões Antes → Depois** + badge de risco (`Baixo`, `Atenção`, `Perigo`).
   - **`/laboratorio` (Arena Red Team vs Blue Team)**:
     - Tabela interativa das 6 falhas ordenadas por gravidade com resultado real da última execução (`lab-report.json`): status no `lab/vulnerable-app` (Explorado ❌) vs `lab/hardened-app` (Bloqueado ✅), métricas do teste de sobrecarga DDoS (req/s, latência, respostas HTTP 429, uptime) e explicação técnica de cada correção.
   - **`/incidente` (War Room dos 30 Minutos + Mini-SIEM)**:
     - Feed ao vivo de eventos/alertas do Mini-SIEM, cronômetro operacional `00:00 → 30:00`, checklist acionável por etapa e botão de **Simular Ataque / Acionar Kill-Switch On-Chain** (com confirmação explícita).
   - **`/protocolo` (Cadeia de Confiança, Benchmark & Widget Multicanal)**:
     - Diagrama do protocolo de verificação, **Painel de Benchmark Anti-Phishing ao Vivo** (matriz de confusão, precisão, recall e taxa de falsos positivos rodando no dataset), e **Bookmarklet instalável** ("Arraste para a barra de favoritos: Verificar com Verity4Glina").

**Quality Gates da Fase 7:**
- `npm run build -w @verity/site` verde sem warnings de acessibilidade/TypeScript.
- Verificação visual e funcional em navegador (desktop + mobile) de todas as 5 páginas sem erros de console.

---

### Fase 8 — Integração Final, Hardening Check e Ensaio da Demo
**Objetivo:** Garantir execução determinística de ponta a ponta com um comando e documentação impecável para a banca.

**Tarefas para o Agente:**
- Script raiz de conveniência (`npm run demo:check` / `npm run test:all`) validando lint, typecheck, testes de todos os workspaces, benchmark de falsos positivos e suíte do laboratório.
- Revisão final de segurança: grep automatizado garantindo zero segredos reais, zero console/log sensível, zero vulnerabilidade fora de `lab/vulnerable-app`, e verificação de que todas as frases da Lina seguem o guia de tom.
- Atualizar `docs/roteiro-demo.md` com o roteiro exato de apresentação (incluindo fallback determinístico offline com Anvil local).

---

## 5. Matriz de Cobertura do Desafio 10

| Requisito do Enunciado | Nível | Onde está no Verity4Glina | Prova / Gate |
| --- | --- | --- | --- |
| Protocolo de verificação (selo, código de sessão, "isto é oficial?") | Fácil | `docs/protocolo.md`, `SealsModule`, `/` | Testes EIP-712 + Handshake |
| Roteiro de resposta da empresa nos primeiros 30 min de um golpe | Fácil | `docs/roteiro-30min.md`, `IncidentModule`, `/incidente` | Teste e2e War Room + Kill-Switch |
| 5+ exemplos de mensagens falsas classificados + revisão de segurança | Fácil | `docs/mensagens-sinteticas.json` (40+ casos), `docs/matriz-ameacas.md` | Benchmark CI |
| Serviço que verifica link, código de mensagem ou carteira contra registro assinado | Médio | `apps/api` (`VerifyModule`, `RegistryModule`), `/` | Vitest + Supertest |
| Laboratório local com sistema próprio (login, painel, upload, DB, writer blockchain) + >= 3 falhas demonstradas e corrigidas com testes | Médio / Difícil | `lab/vulnerable-app` vs `lab/hardened-app` (6 falhas), `docs/relatorio-laboratorio.md`, `/laboratorio` | `npm run lab:verify -w @verity/lab` |
| Teste de sobrecarga (DDoS) com serviço de pé + rate limit + alerta de incidente | Difícil | `lab/load.mjs`, `@nestjs/throttler`, `SiemModule`, `/incidente` | `autocannon` + testes SIEM |
| Decodificação + simulação de transação antes da assinatura + risco + Lina | Difícil | `WalletFirewallModule`, `LinaModule`, `contracts/mocks`, `/carteira` | Testes 6 cenários + diff EVM |
| Heurísticas anti-phishing + comunicados assinados verificáveis em rede de teste + testes contra falsos positivos | Difícil | `packages/shared`, `RegistroOficial.sol` (Anvil + Sepolia), `GET /verify/benchmark` | Gate CI `FPR <= 5%`, `Recall >= 90%` |
| **Diferencial 1:** Auditoria Client-Side de PDFs e Áudios (SHA-256 + Metadados Forenses + C2PA, zero upload) | Inovação | `packages/shared/src/forensics`, `/` | Testes com fixtures PDF/Áudio |
| **Diferencial 2:** Handshake Anti-Deepfake para validar assessor em ligação (Código/QR dinâmico) | Inovação | `SealsModule`, `/` | Testes de expiração/assinatura |
| **Diferencial 3:** Arena Red vs Blue ao vivo + War Room conectado ao Kill-Switch on-chain | Inovação | `lab/`, `SiemModule`, `IncidentModule`, `/laboratorio`, `/incidente` | Teste e2e completo |

---

## 6. Invariantes e Guardrails para Agentes de IA

Qualquer agente de IA trabalhando neste repositório **deve obedecer estritamente** às regras abaixo (espelhadas em `.cursor/rules/verity.mdc`):

1. **Contratos antes de código:** altere schemas primeiro em `packages/shared`, rode `npm run build -w @verity/shared` e só então atualize consumidores (`apps/api`, `apps/site`, `lab`).
2. **Isolamento absoluto de vulnerabilidades:** `apps/api`, `apps/site`, `packages/shared` e `contracts` **nunca** podem conter código deliberadamente vulnerável. Código vulnerável existe **somente** em `lab/vulnerable-app`, limitado a `127.0.0.1` e com banner de treino.
3. **Semântica rigorosa do verificador:** status permitidos são exclusivamente `recognized`, `not_recognized` ou `cannot_confirm` — **nunca** exibir "seguro" ou "golpe comprovado".
4. **Regras da Lina:** explica e educa em português do Brasil com tom calmo e objetivo; **nunca** recomenda investimento, **nunca** inventa regra fora das evidências retornadas pela API e mantém modo determinístico como padrão.
5. **Privacidade e Zero Segredos:** nenhum segredo real no repositório; `.env` e `*.db` fora do Git; logger **nunca** grava corpo cru, senha, token, arquivo, semente ou chave privada; verificação de PDF/áudio ocorre **100% no navegador** (apenas hash opcional vai à API).
6. **Higiene de Engenharia:** TypeScript estrito, ESM, versões npm exatas (sem `^` nem `~`), domínios fictícios `.example`, Conventional Commits e **nenhum `git push` sem pedido explícito**.

---

## 7. Como Rodar

Requisitos: Node.js 24, npm 11, Docker (para o laboratório).

```bash
cp .env.example .env
npm install
npm run dev:api
npm run dev:site
```

- API NestJS: `http://127.0.0.1:3000`
- Site: `http://127.0.0.1:4321`
- Operador, na página de incidente: usuário `operador.glina` e senha `senha-ficticia-local` do `.env.example`. A senha não entra no log. Sem essas variáveis, `/admin` responde desligado.

Contratos e publicação local (`contracts/`):

```bash
npm run publish:local
```

O comando lê `apps/api/data/sample-registry.json` (ou `REGISTRY_FILE`), assina novamente com `SIGNER_PRIVATE_KEY` (padrão fictício `0x0000…0001`, endereço `0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf`), grava a versão no SQLite da API (`DATABASE_PATH`) e publica no `RegistroOficial` da rede simulada do Hardhat (concedendo `SIGNER_ROLE` caso necessário).

Deploy opcional na Sepolia:

```bash
npm run deploy:sepolia -w @verity/contracts
```

Laboratório local (`127.0.0.1`):

```bash
docker compose -f lab/docker-compose.yml up --build
npm run load -w @verity/lab
```

Verificação completa (Quality Gate padrão):

```bash
npm run lint
npm run typecheck
npm test
npm run build
npm run demo:check
```

Consulte também [`docs/arquitetura-e-stack.md`](docs/arquitetura-e-stack.md) para a justificativa detalhada de arquitetura e escolhas de stack (incluindo a evolução da API para NestJS modular).

---

## 8. Uso de IA e Transparência

- **Fase 1 (Scaffolding inicial):** Cursor + Grok 4.7 para estrutura inicial do monorepo, contrato `RegistroOficial.sol`, esqueleto inicial, documentação de base e CI.
- **Integração & Protocolo (`feat/operator-publish`):** Fechamento do protocolo (`SIGNER_ROLE`, `PUBLISHER_ROLE`, validade e as duas revogações) e fluxo do operador (`npm run publish:local`) gravando no SQLite e na rede simulada.
- **Planejamento e Evolução (Fases 2–8):** Refatoração da API para NestJS modular (SOLID/Clean Code), Firewall Web3 pré-assinatura com simulação EVM, Laboratório dual-container completo com ataques/defesas e testes, Benchmark anti-phishing, War Room de resposta a incidentes e esteiras DevSecOps — com revisão humana de todas as falas da Lina e decisões de segurança.

## Licença

MIT. Veja `LICENSE`.
