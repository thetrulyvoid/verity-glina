# Relatório do Laboratório de Segurança (Red Team vs Blue Team)

Executado em: `2026-12-03T18:53:55.202Z` (exclusivamente em `127.0.0.1`).

- **Sistema testado:** Portal do Atualizador Glina (Fictício, 127.0.0.1)
- **Escopo isolado:** `lab/vulnerable-app` (alvo intencionalmente frágil) vs `lab/hardened-app` (cópia blindada espelhada). A API principal (`apps/api`) permanece 100% blindada.

## Falhas encontradas, impacto e comprovação de correção

| ID | Gravidade | Falha | Alvo Vulnerável | Alvo Blindado | Correção aplicada |
| --- | --- | --- | --- | --- | --- |
| F01 | **Crítica** | SQL Injection no login administrativo | Explorado ❌ (HTTP 200) | Bloqueado ✅ (HTTP 401) | Prepared statements parametrizados (?) + validação estrita de entrada. |
| F02 | **Crítica** | Quebra de autorização + segredo exposto na rotina on-chain | Explorado ❌ (HTTP 200) | Bloqueado ✅ (HTTP 403) | RBAC estrito (role === 'admin'), segredos só em env e resposta sem vazar chaves. |
| F03 | **Alta** | Senhas em texto claro e tokens de sessão previsíveis | Explorado ❌ (HTTP 200) | Bloqueado ✅ (HTTP 200) | Hash Argon2id nas senhas e tokens aleatórios de 256 bits comparados com timingSafeEqual. |
| F04 | **Alta** | Stored XSS e Path Traversal no envio de documentos | Explorado ❌ (HTTP 201) | Bloqueado ✅ (HTTP 400) | Bloqueio de traversal, validação de magic bytes (PDF/PNG), escape HTML e CSP estrita. |
| F05 | **Alta** | Falta de rate limit e limite de corpo (negação de serviço / DoS) | Explorado ❌ (HTTP 401) | Bloqueado ✅ (HTTP 413) | Rate limiting (HTTP 429), limite de corpo (16kb -> HTTP 413) e estabilidade sob carga. |
| F06 | **Média** | Ausência de monitoramento e alerta de incidente | Explorado ❌ (HTTP 200) | Bloqueado ✅ (HTTP 200) | Mini-SIEM registrando SQLi, traversal, falhas de auth e rajadas 429 com alertas. |

## Teste de Sobrecarga (Negação de Serviço / DoS)

- **Ferramenta:** `autocannon` (20 conexões simultâneas em `127.0.0.1`)
- **Total de requisições:** 6790 (3395.5 req/s médios)
- **Bloqueios HTTP 429 (Rate Limit):** 6772
- **Erros de socket / Timeouts:** 0 erros / 0 timeouts
- **Eventos capturados pelo Mini-SIEM:** 50
