# Matriz de Ameaças — Verity4Glina

Cenário fictício (Hacklab Glina 2026 — Desafio 10). Cada linha aponta um controle que existe no código e um teste. O resultado abaixo é o que a suíte local observa, não uma certificação.

## Atores

| Ator | Objetivo |
| --- | --- |
| Investidor | Ver se um canal consta no registro. Reconhecido não significa seguro. |
| Operador do registro | Publicar e revogar a lista com sessão e papel. |
| Golpista | Imitar canal ou induzir uma autorização larga. |
| Invasor do atualizador | Agir só na cópia de treino em `127.0.0.1`. |

## Laboratório local

Falhas intencionais apenas em `lab/vulnerable-app/server.mjs`. A cópia `lab/hardened-app/server.mjs` aplica o controle. Detalhe e HTTP observado: [`relatorio-laboratorio.md`](relatorio-laboratorio.md).

| Ameaça | Impacto | Controle | Teste | Resultado observado |
| --- | --- | --- | --- | --- |
| SQL injection no login | Entrar como admin sem a senha | Consulta com `?` e recusa de formato | `probeSqlInjection` em `lab/verify-lab.mjs` | Explorável no alvo frágil; o blindado responde 400 ou 401 |
| Publicação por quem não é admin | A conta de leitura dispara a conta do nó que tem `PUBLISHER_ROLE` e altera `latest()` | Sessão admin e `hasRole(PUBLISHER_ROLE)` antes da transação | `lab/chain-suite.mjs` casos C01 e C02. O probe sem EVM em `lab/verify-lab.mjs` não escreve no contrato | Nesta execução do relatório: C01 HTTP 200 e `latest()` foi de 0 para 41; C02 HTTP 403 e `latest()` permaneceu 41 |
| Senha em claro e token previsível | Sessão forjável se o banco vazar | Argon2id e token de 32 bytes | `probeAuthAndPasswords` | Token `sess-…` no frágil; 64 hex no blindado |
| XSS armazenado no título | Script no painel | Escape e CSP `default-src 'none'` | `probeStoredXss` | `<script>` no HTML frágil; `&lt;script&gt;` no blindado |
| Path traversal no nome do arquivo | Arquivo fora da pasta de upload | Recusa `..`, `/` e `\` | `probePathTraversal` | Grava fora no frágil; 400 `invalid_filename` no blindado |
| Corpo grande e rajada | Esgota o processo de treino | 16 kb e limite de taxa | `probeRateLimitAndBodyDoS` | Frágil aceita corpo grande; blindado responde 413 e 429 na rajada |
| Sem monitoramento | O ataque não fica registrado | Eventos em `GET /siem` | `probeSiemMonitoring` | `monitoringEnabled: false` no frágil; eventos no blindado |
| Segredo na resposta de publicação | A chave de treino sai no JSON | Resposta só com o hash | `probeSecretLeak` | Campo presente no frágil; ausente no blindado |
| Sessão sem prazo | Token roubado não caduca | `expires_at` | `probeSessionExpiry` | Perfil segue 200 no frágil; 401 no blindado depois do gancho de teste |
| Entrada de login fora do formato | A string segue para a consulta | 3–32 caracteres `[a-z0-9._-]` | `probeInvalidInput` | Frágil não responde 400; blindado responde 400 |
| Perfil de outro usuário | Analista lê a senha do admin | Só o próprio `userId`, sem senha | `probeIdor` | 200 com senha no frágil; 403 no blindado |

Contas e senhas ficam só no código do laboratório. Este texto não as repete.

## Plataforma

| Ameaça | Impacto | Controle | Teste | Limite |
| --- | --- | --- | --- | --- |
| Domínio parecido ou pedido de segredo | A pessoa trata a mensagem como oficial | Heurísticas e registro assinado | `docs/mensagens-sinteticas.json` e `packages/shared/src/heuristics.test.ts` | O conjunto de 40 casos é curado. Os erros conhecidos estão em `docs/mensagens-adversariais.json` |
| Assinatura inválida, lista vencida ou versão revogada | Selo indevido | `cannot_confirm` | `apps/api/test/verify.test.ts` e `apps/api/test/platform.test.ts` | Sem nó local, a prova é `local_registry`, não on-chain |
| Autorização ilimitada ou contrato fora da lista | Assinatura que esvazia a conta de teste | Decodificador e classificação | `apps/api/test/wallet-analyzer.test.ts` | A tabela de saldo é ilustrada. A leitura real antes/depois continua pendente. Ver `docs/limites-verificador.md` |
| Publicação sem sessão | Lista falsa na API | `AdminGuard` | `apps/api/test/operator-admin.test.ts` | Não derruba todas as sessões de uma vez |
| Log com senha ou token | Vazamento em auditoria | Redação no logger | `apps/api/test/logger.test.ts` | Não cobre todo `console.log` de dependências |
