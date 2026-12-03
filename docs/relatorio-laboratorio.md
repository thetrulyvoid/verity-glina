# Relatório do Laboratório de Segurança

Executado em: `2026-12-03T21:09:10.720Z`.
Commit-base (HEAD): `9eb951c48986451bf65c9caa79a59ed49578adf8`. Árvore de trabalho: suja.
Impressão digital SHA-256 dos arquivos executados: `bfb4fc09dda52e7a0dc6f9026ec511d601464c528fe989e1f3a4a63f74954cfa`.
Arquivos: `lab/verify-lab.mjs`, `lab/chain-suite.mjs`, `lab/chain-publish.test.mjs`, `lab/local-node.mjs`, `lab/registry-client.mjs`, `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`, `lab/lab.test.mjs`.
Com a árvore suja, o commit-base sozinho não identifica a versão que passou na suíte. A impressão digital resume o conteúdo desses arquivos no momento da execução.
Somente em 127.0.0.1, com portas efêmeras. Dados e senhas são fictícios e exclusivos deste laboratório.

A tabela de falhas abaixo é a suíte sem EVM: não implanta RegistroOficial e não prova publicação on-chain. A prova on-chain está na seção seguinte, gerada por lab/chain-suite.mjs em 127.0.0.1. chain_log só guarda uma cópia depois do recibo de sucesso.

As falhas abaixo existem de propósito apenas em `lab/vulnerable-app/server.mjs`. A cópia `lab/hardened-app/server.mjs` aplica o controle. `apps/api` não contém esse código.

## Suíte sem EVM

Estes HTTP não escrevem em `RegistroOficial`. Publicação on-chain está na seção própria.

## Resultado observado

| ID | Gravidade | Falha | Vulnerável | Blindado |
| --- | --- | --- | --- | --- |
| F01 | Crítica | SQL Injection no login administrativo | explorado HTTP 200 | bloqueado HTTP 400 |
| F02 | Crítica | Publicação por usuário sem papel de admin | explorado HTTP 503 | bloqueado HTTP 403 |
| F03 | Alta | Senhas em texto claro e tokens de sessão previsíveis | explorado HTTP 200 | bloqueado HTTP 200 |
| F04 | Alta | Stored XSS no título do documento | explorado HTTP 201 | bloqueado HTTP 201 |
| F05 | Alta | Path traversal no nome do arquivo | explorado HTTP 201 | bloqueado HTTP 400 |
| F06 | Alta | Falta de limite de corpo e de taxa no login | explorado HTTP 401 | bloqueado HTTP 413 |
| F07 | Média | Ausência de monitoramento e alerta de incidente | explorado HTTP 200 | bloqueado HTTP 200 |
| F08 | Crítica | Segredo de publicação na resposta | explorado HTTP 503 | bloqueado HTTP 503 |
| F09 | Alta | Sessão sem expiração | explorado HTTP 200 | bloqueado HTTP 401 |
| F10 | Média | Entrada de login fora do formato | explorado HTTP 401 | bloqueado HTTP 400 |
| F11 | Crítica | Leitura do perfil de outro usuário | explorado HTTP 200 | bloqueado HTTP 403 |

### F01 — SQL Injection no login administrativo

- Gravidade: Crítica
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeSqlInjection` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /login em 127.0.0.1 com username admin' -- e password de um caractere. O frágil responde 200. O blindado responde 400.
- Impacto: Bypass de autenticação como admin sem conhecer a senha.
- Causa: O alvo frágil monta a SQL concatenando o usuário e a senha. Nesta prova a senha tem um caractere e o usuário contém aspas, então o alvo blindado responde 400 invalid_username na checagem de formato, antes da consulta. A consulta do blindado, quando o formato passa, usa o placeholder ?.
- Correção: Recusa de formato antes da consulta e, para nome válido, SELECT com placeholder ?.
- Prova: `probeSqlInjection` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 200 (explorado); blindado HTTP 400 (bloqueado).

### F02 — Publicação por usuário sem papel de admin

- Gravidade: Crítica
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeAuthAndPasswords` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /login com a conta de leitura e POST /publish sem nó. O frágil responde 503 com published false. O blindado responde 403. Este probe não prova escrita on-chain.
- Impacto: Uma conta de leitura atravessa a autorização. Sem nó, a resposta não alega publicação.
- Causa: O alvo frágil não lê o papel e chama o cliente do contrato. Sem chain, a resposta é 503 chain_unavailable e published false. O blindado devolve 403 antes da chamada. A mudança de latest() é medida em lab/chain-suite.mjs, não neste probe.
- Correção: O blindado exige sessão admin e o papel PUBLISHER_ROLE da conta do nó local antes de enviar a transação.
- Prova: `probeAuthAndPasswords` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 503 (explorado); blindado HTTP 403 (bloqueado).

### F03 — Senhas em texto claro e tokens de sessão previsíveis

- Gravidade: Alta
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeAuthAndPasswords` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /login com a conta de leitura. O token do frágil começa com sess-. O token do blindado casa com 64 caracteres hexadecimais. Este relatório não copia senha nem token.
- Impacto: Forjamento trivial de sessão e comprometimento imediato em vazamento de banco.
- Causa: A tabela users do alvo frágil guarda a senha em claro. O token devolvido é sess-, o id e o nome. O blindado guarda só o hash Argon2id e devolve 64 caracteres hexadecimais de randomBytes(32).
- Correção: Argon2id na senha. O token aleatório é guardado só como SHA-256 e comparado com timingSafeEqual.
- Prova: `probeAuthAndPasswords` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 200 (explorado); blindado HTTP 200 (bloqueado).

### F04 — Stored XSS no título do documento

- Gravidade: Alta
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeStoredXss` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /documents com título <script> e arquivo PDF sintético; abrir GET /panel.
- Impacto: O navegador do operador executa o script gravado no painel.
- Causa: GET /panel do alvo frágil interpola o título no HTML. O blindado grava o mesmo PDF sintético (HTTP 201), escapa o título para &lt;script&gt; e envia content-security-policy default-src 'none'. Esta prova não cobre o nome do arquivo.
- Correção: Escape HTML do título e CSP default-src 'none'. O arquivo PDF sintético é aceito.
- Prova: `probeStoredXss` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 201 (explorado); blindado HTTP 201 (bloqueado).

### F05 — Path traversal no nome do arquivo

- Gravidade: Alta
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probePathTraversal` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /documents com filename ../fora.pdf e corpo PDF sintético.
- Impacto: O arquivo é gravado fora da pasta de upload do laboratório.
- Causa: O alvo frágil faz join(uploadDir, filename), e ../fora.pdf sai da pasta verity-lab-vuln-*. O blindado recusa .., / e \ com 400 invalid_filename antes de gravar. O título desta prova é texto comum, sem script.
- Correção: Recusa nome com '..', '/' ou '\' antes de gravar.
- Prova: `probePathTraversal` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 201 (explorado); blindado HTTP 400 (bloqueado).

### F06 — Falta de limite de corpo e de taxa no login

- Gravidade: Alta
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeRateLimitAndBodyDoS` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /login com JSON de cerca de 32 kb. Depois, autocannon em /health do blindado. O frágil responde diferente de 413. O blindado responde 413, gera HTTP 4xx na rajada e fica com zero erros e zero timeouts.
- Impacto: Um corpo grande segue para o processo e não há contagem de pedidos.
- Causa: O alvo frágil concatena o corpo inteiro, sem teto e sem contador. O blindado responde 413 acima de 16 kb e limita a taxa. A rajada desta prova é autocannon dentro de probeRateLimitAndBodyDoS: 20 conexões, 2 segundos, só GET /health. lab/load.mjs é outro script e não é chamado aqui.
- Correção: Teto de corpo de 16 kb (HTTP 413) e limite de taxa (HTTP 429). A rajada não mede indisponibilidade ampla.
- Prova: `probeRateLimitAndBodyDoS` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 401 (explorado); blindado HTTP 413 (bloqueado).

### F07 — Ausência de monitoramento e alerta de incidente

- Gravidade: Média
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeSiemMonitoring` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: GET /siem nos dois processos, depois dos outros probes. O frágil responde 200 com monitoringEnabled false. O blindado responde 200 com monitoringEnabled true e events.length maior que zero.
- Impacto: Os probes anteriores não deixam rastro neste processo.
- Causa: GET /siem do alvo frágil devolve monitoringEnabled false e events vazio, sem ter gravado os probes. O blindado grava eventos durante a suíte e devolve monitoringEnabled true com essa lista.
- Correção: GET /siem do blindado lista os eventos gravados pelos probes.
- Prova: `probeSiemMonitoring` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 200 (explorado); blindado HTTP 200 (bloqueado).

### F08 — Segredo de publicação na resposta

- Gravidade: Crítica
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeSecretLeak` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /login com a conta admin e POST /publish sem nó. A prova olha o tipo do campo no frágil e a ausência da palavra secret no JSON do blindado. O valor não entra neste relatório.
- Impacto: Quem publica recebe a chave fictícia de treino no JSON.
- Causa: O alvo frágil inclui signerSecretUsed mesmo quando published é false. O blindado não usa essa palavra. Sem nó, os dois respondem chain_unavailable. Este probe não prova publicação on-chain.
- Correção: A resposta do blindado traz o resultado da publicação, sem segredo.
- Prova: `probeSecretLeak` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 503 (explorado); blindado HTTP 503 (bloqueado).

### F09 — Sessão sem expiração

- Gravidade: Alta
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeSessionExpiry` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /login com a conta de leitura, POST /lab/expire-sessions só no blindado e GET /profile?id=2 com o token. O frágil segue 200. O blindado responde 401.
- Impacto: Um token roubado continua válido sem prazo.
- Causa: O alvo frágil não guarda prazo de sessão. O blindado grava expires_at. A prova chama POST /lab/expire-sessions, que só existe quando o servidor de teste sobe com allowTestExpiry, zera expires_at e repete GET /profile. Esse gancho não faz parte do produto.
- Correção: Sessão com expires_at. O gancho que zera o prazo existe só no servidor de teste.
- Prova: `probeSessionExpiry` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 200 (explorado); blindado HTTP 401 (bloqueado).

### F10 — Entrada de login fora do formato

- Gravidade: Média
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeInvalidInput` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /login com username de um caractere. O frágil não responde 400. O blindado responde 400 invalid_username.
- Impacto: Nome curto ou com metacaractere segue para a consulta.
- Causa: O alvo frágil interpola o usuário na SQL sem checar tamanho. O blindado exige 3 a 32 caracteres em [a-z0-9._-] e senha de 8 a 128 antes do SELECT.
- Correção: Usuário de 3 a 32 caracteres [a-z0-9._-] e senha de 8 a 128, antes da consulta.
- Prova: `probeInvalidInput` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 401 (explorado); blindado HTTP 400 (bloqueado).

### F11 — Leitura do perfil de outro usuário

- Gravidade: Crítica
- Sistema: Portal do Atualizador Glina, processos locais. Esta falha pertence à suíte sem EVM.
- Arquivos: `lab/vulnerable-app/server.mjs`, `lab/hardened-app/server.mjs`.
- Pré-requisito: função `probeIdor` de `lab/verify-lab.mjs`, em 127.0.0.1. Não usar contra outro host.
- Reprodução: POST /login com a conta de leitura e GET /profile?id=1. O frágil responde 200 e o JSON inclui password. O blindado responde 403 e não inclui profile.
- Impacto: A conta de analista lê a senha em claro do administrador.
- Causa: GET /profile do alvo frágil, com qualquer Authorization, lê o id pedido e devolve a coluna password. O blindado exige sessão, id inteiro e id igual a session.userId. Outro id recebe 403. O próprio perfil traz id, username e role.
- Correção: Só o próprio userId é lido, e a resposta não traz hash nem senha.
- Prova: `probeIdor` em `lab/verify-lab.mjs`.
- Suíte: `lab/lab.test.mjs` só chama `runLabSuite` e exige que esta falha tenha sido explorada e bloqueada. O pedido HTTP está na função acima.
- Observado nesta execução: vulnerável HTTP 200 (explorado); blindado HTTP 403 (bloqueado).

## Carga controlada

autocannon por 2s, 20 conexões, só em `/health` do alvo blindado.
Pedidos: 7900. Média: 3950.5 req/s. HTTP 4xx: 7892. Erros: 0. Timeouts: 0.
Eventos no SIEM do alvo blindado nesta execução: 50.

Isso mostra um limite de taxa numa rajada curta e local. Não é garantia contra negação de serviço.

## Publicação on-chain

Nó local: `http://127.0.0.1:44767`. chainId: 31337. Encerrado ao fim: sim.
Contrato: `0x5FbDB2315678afecb367f032d93F642f64180aa3`.
Conta descartável do nó com PUBLISHER_ROLE e SIGNER_ROLE: `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`. O construtor concede os dois papéis. Nenhuma chave privada entra no repositório.
O sucesso exige o recibo da transação. `chain_log` só recebe uma cópia depois desse recibo.
Resultado da suíte: todos os casos passaram.

| Caso | HTTP | published | latest antes | latest depois | erro |
| --- | --- | --- | --- | --- | --- |
| C01 | 200 | sim | 0 | 41 | — |
| C02 | 403 | não | 41 | 41 | forbidden_role |
| C03 | 200 | sim | 41 | 42 | — |
| C04 | 400 | não | 42 | 42 | invalid_hash |
| C05 | 400 | não | 42 | 42 | invalid_version |
| C06 | 409 | não | 42 | 42 | version_already_published |
| C07 | 502 | não | 42 | 42 | transaction_failed |
| C08 | 503 | não | 42 | 42 | rpc_error |

- C01 — Conta de leitura no alvo frágil publica no contrato: passou. Transação: 0xfc04473e3c92db3952eb89be79eb8e6d47bd6dfcf320a03508b0073c0523f912.
- C02 — Conta sem papel no alvo blindado não altera latest(): passou. Transação: nenhuma.
- C03 — Admin do alvo blindado publica e latest() muda: passou. Transação: 0xe7e767ca3fb4d1a39735298698d41bed425c85a6a2d80ecb04f4a9de67677a69.
- C04 — Hash inválido não publica: passou. Transação: nenhuma.
- C05 — Versão 0 não publica: passou. Transação: nenhuma.
- C06 — Versão já publicada não altera latest(): passou. Transação: nenhuma.
- C07 — Transação revertida não alega publicação: passou. Transação: nenhuma.
- C08 — RPC local indisponível não alega publicação: passou. Transação: nenhuma.

A leitura de saldo e de permissão de ativos continua fora deste fluxo. Aqui só entram metadados fictícios do registro.
