# Playbook Operacional: Primeiros 30 Minutos de Resposta a um Golpe

Procedimento fictício de resposta a incidentes da Glina, integrado ao **Mini-SIEM** e ao **War Room** (`/incidente`).

## Bloco 1: 0–5 min — Triagem, Contenção e Kill-Switch

1. **Detecção**: alerta do Mini-SIEM (`GET /siem/alerts`) por cluster de domínios lookalike, falha repetida de autenticação, payload anômalo ou denúncia de investidor.
2. **Confirmar IOCs**: listar domínios falsos, carteiras de destino, contratos drainer ou hashes de PDFs/áudios adulterados.
3. **Acionar Kill-Switch (`POST /admin/registry/revoke`)**:
   - Se houver suspeita de comprometimento de chave, canal ou versão publicada, revogar imediatamente a versão no contrato [`RegistroOficial.sol`](../contracts/contracts/RegistroOficial.sol) via `revoke(version, reason)`.
   - Bloquear sessões administrativas ativas.

## Bloco 2: 5–15 min — Comunicação Verificável e Proteção ao Investidor

1. **Emitir Comunicado Oficial Assinado (EIP-712)** via `POST /admin/communiques` informando o canal/domínio falso identificado e reforçando que a Glina nunca solicita senha, seed phrase ou transferência emergencial.
2. **Atualizar a lista pública** com os domínios/carteiras legítimos e manter entradas comprometidas como `revoked`.
3. **Orientar atendimento**: ativar validação obrigatória via **Código de Sessão Dinâmico (120s)** para qualquer contato telefônico durante a janela de crise.

## Bloco 3: 15–25 min — Forense e Bloqueio de Superfície

1. **Exportar trilha sanitizada do Mini-SIEM** (`GET /siem/events`) preservando evidências sem vazar dados sensíveis.
2. **Conferir integridade**: validar que o `keccak256` do snapshot local no SQLite WAL bate exatamente com o `registryHash` publicado na blockchain.
3. **Rotacionar segredos e credenciais**: trocar `ADMIN_TOKEN`, chaves de sessão e revisar permissões `PUBLISHER_ROLE`.

## Bloco 4: 25–30 min — Fechamento e Prevenção de Regressão

1. **Atualizar suíte de benchmark**: incluir as mensagens, domínios e padrões de engenharia social do incidente em `docs/mensagens-sinteticas.json`.
2. **Executar Quality Gate**: rodar `GET /verify/benchmark` e `npm test` garantindo `FPR <= 5%` e `Recall >= 90%`.
3. **Registrar lições aprendidas** no War Room (`/incidente`) e marcar o incidente como `contained`.
