# Primeiros 30 minutos

Simulação fictícia. Nenhum passo envia mensagem real. O canal de aviso da simulação é o quadro interno `#plantao-glina.example`. Ele não existe fora deste texto.

Responsáveis:

- Plantão: confirma o alerta e guarda a evidência.
- Operador do registro: papel `PUBLISHER_ROLE`, revoga a versão e publica o comunicado.
- Atendimento: orienta quem ligar, sem disparar mensagem.

## 0–5 min — Triagem e contenção

| Ação | Quem | Onde | Estado |
| --- | --- | --- | --- |
| Ler alertas | Plantão | `GET /siem/alerts` | Suportado |
| Ler eventos sem senha, token ou documento | Plantão | `GET /siem/events` | Suportado. Não há arquivo de exportação; a evidência é a resposta JSON |
| Revogar a versão ativa | Operador | `POST /admin/registry/revoke` com sessão ou `ADMIN_TOKEN` | Suportado no SQLite. A transação on-chain só sai se o nó e o contrato estiverem configurados |
| Encerrar a sessão atual | Operador | `POST /admin/auth/logout` | Suportado só para o token apresentado |
| Encerrar todas as sessões de operador | Operador | — | Não suportado |

## 5–15 min — Aviso e investidor

| Ação | Quem | Onde | Estado |
| --- | --- | --- | --- |
| Publicar comunicado assinado | Operador | `POST /admin/communiques` | Suportado. Fica na API local |
| Avisar no quadro `#plantao-glina.example` | Plantão | Texto deste roteiro | Manual. Não há envio |
| Orientar quem perguntar | Atendimento | Verificador e código de sessão em `/` | Manual. Dizer: reconhecido significa que o canal está na lista vigente; não reconhecido não é golpe comprovado; sem assinatura válida ou fora do prazo, não dá para confirmar |
| Pedir senha, semente ou transferência | — | — | Fora do roteiro |

## 15–25 min — Conferência

| Ação | Quem | Onde | Estado |
| --- | --- | --- | --- |
| Comparar hash local e `latest()` | Operador | `GET /registry/status` | Suportado. Sem nó, `source` fica `local_registry` e `hashMatchesOnChain` fica nulo |
| Trocar `ADMIN_TOKEN` e a chave de teste | Operador | `.env` local, fora do Git | Manual |
| Isolar o laboratório | Plantão | Processos e o Hardhat da suíte só em `127.0.0.1` | Já é o desenho. `POST /publish` do laboratório só aceita chainId 31337. Não apontar a suíte para outro host. A revogação da API continua em `POST /admin/registry/revoke` |

## 25–30 min — Depois

| Ação | Quem | Onde | Estado |
| --- | --- | --- | --- |
| Incluir a mensagem nova no conjunto | Plantão | `docs/mensagens-sinteticas.json` | Manual. Rodar o benchmark de novo |
| Marcar o exercício como contido | Plantão | passos do incidente em `/incidente` | Suportado quando todos os passos do exercício são marcados (`status: contained`) |
| Enviar relatório para fora | — | — | Não fazer nesta simulação |
