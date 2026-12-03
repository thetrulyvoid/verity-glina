# Matriz de Ameaças — Verity4Glina

Cenário fictício (Hacklab Glina 2026 — Desafio 10). Todas as ameaças estão mapeadas para controles implementados e testes automatizados.

## Atores

| Ator | Objetivo |
| --- | --- |
| Investidor | Verificar em 10 segundos se canal, arquivo, assessor ou assinatura é oficial. |
| Operador do registro | Publicar listas assinadas e revogar versões comprometidas em segundos. |
| Golpista (Engenharia Social / Drainer) | Imitar domínios, adulterar PDFs/áudios, clonar voz ou induzir `approve`/`Permit` ilimitado. |
| Invasor do sistema atualizador | Explorar SQLi, XSS, upload, quebra de auth ou DDoS para publicar hash falso ou derrubar o verificador. |

## Superfícies, Riscos e Cobertura por Testes

| Superfície / Entrada | Ameaça | Impacto | Probabilidade | Controle Implementado | Prova Automatizada |
| --- | --- | --- | --- | --- | --- |
| `POST /verify` | Homógrafos Unicode, typosquatting, engenharia social, texto misto | Alto | Alta | Normalização NFKC, Damerau-Levenshtein, extrator multicanal, regex com negação | `packages/shared/src/heuristics.test.ts` + `GET /verify/benchmark` (`FPR <= 5%`) |
| `POST /verify` (Flood / DoS) | Negação de serviço por enxurrada ou payload gigante | Alto | Alta | `@nestjs/throttler` (`HTTP 429`), `express.json({ limit: "16kb" })` (`HTTP 413`), Helmet | `apps/api/test/platform.test.ts` + `lab/lab.test.mjs` (`autocannon`) |
| `POST /seals/*` & Browser | Áudio deepfake em ligação, PDF adulterado ou com `/JS` | Crítico | Alta | Handshake EIP-712 (120s), SHA-256 + forense client-side (zero upload) | `packages/shared/src/forensics.test.ts` + `apps/api/test/platform.test.ts` |
| `POST /wallet/inspect` | Wallet drainer via `approve(MaxUint256)`, `setApprovalForAll`, `Permit` | Crítico | Alta | Decodificador ABI/EIP-712 + simulação EVM + classificação de risco + Lina | `packages/shared/src/wallet.test.ts` + `apps/api/test/platform.test.ts` |
| `/admin/*` & `RegistroOficial.sol` | Publicação não autorizada, brute force, vazamento de token/chave | Crítico | Média | `AdminGuard` (`timingSafeEqual`), `AccessControl` (`PUBLISHER_ROLE`), logger redigido | `contracts/test/RegistroOficial.ts` + `apps/api/test/logger.test.ts` |
| Lab: Login, Painel, Upload, DB | SQLi, Stored XSS, Path Traversal, senhas em claro, falta de SIEM | Crítico | Alta | Prepared statements, `Argon2id`, magic bytes + UUID, CSP, Mini-SIEM | `lab/lab.test.mjs` (`6/6` explorados em `:4001`, `6/6` bloqueados em `:4002`) |
