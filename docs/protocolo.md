# Protocolo de Verificação e Selos Oficiais — Verity Glina

Cenário fictício (Hacklab Glina 2026 — Desafio 10). O objetivo deste protocolo é permitir que qualquer investidor verifique **em até 10 segundos** se uma mensagem, link, carteira, documento PDF, áudio ou assessor em ligação pertence à Glina.

## 1. Os Três Estados do Verificador

O verificador **nunca** exibe "seguro" ou "golpe comprovado". Ele responde exclusivamente em três estados auditáveis:

| Estado | Significado | Ação recomendada ao investidor |
| --- | --- | --- |
| `recognized` | Corresponde exatamente a uma entrada ativa no Registro Oficial com assinatura EIP-712 válida e dentro da validade. | Prosseguir conferindo os caracteres e o contexto da solicitação. |
| `not_recognized` | Não consta como entrada ativa, foi revogado ou apresenta sinais de imitação (homógrafo, typosquatting, engenharia social). | Parar imediatamente. Não clicar, não enviar dados e não assinar transações. |
| `cannot_confirm` | Registro expirado, assinatura inválida, versão revogada on-chain ou texto genérico sem identificador verificável. | Não assumir que é oficial; consultar diretamente `https://glina.example/comunicados`. |

## 2. Registro Oficial Assinado (EIP-712) + Prova On-Chain

O documento JSON do registro vigente contém:
- `version`, `issuedAt`, `validUntil`, `signer`, `signature` (EIP-712 `OfficialRegistryAttestation`).
- `entries[]`: `{ type, value, label, status }` onde `type` ∈ `domain | wallet | channel | communique | artifact_hash | advisor` e `status` ∈ `active | revoked`.
- **Canonicalização e hash on-chain**: a assinatura sai do documento, as chaves são ordenadas recursivamente mantendo a ordem de `entries[]`, e o `keccak256` UTF-8 é gravado no contrato [`RegistroOficial.sol`](../contracts/contracts/RegistroOficial.sol).
- Se `revoke(version, reason)` for acionado no contrato, a API rebaixa imediatamente as respostas para `cannot_confirm` com alerta de revogação.

## 3. Selos Anti-Impersonation e Anti-Deepfake

1. **Comunicados Oficiais Assinados (`OfficialCommunique` EIP-712)**: cada comunicado recebe código único (`COM-YYYY-NNN`), assinatura EIP-712 e validade vinculada à versão do registro.
2. **Handshake Anti-Deepfake para Ligações e Áudios (`AdvisorSessionHandshake`)**: durante uma chamada telefônica ou conversa, o assessor gera um código dinâmico curto (`GLINA-XXXX`) válido por **120 segundos** e assinado em EIP-712. O investidor confere o código na tela principal em menos de 10 segundos.
3. **Auditoria Forense Client-Side de PDFs e Áudios (Zero Upload)**: o navegador calcula localmente o `SHA-256` via Web Crypto API e inspeciona metadados forenses (scripts `/JS`/`/OpenAction` em PDF, encoders/sintetizadores e blocos **C2PA/JUMBF** em áudio). Apenas o hash `SHA-256` é enviado para conferência contra o registro.

## 4. Firewall Web3 Pré-Assinatura

Antes de assinar qualquer transação ou mensagem off-chain (`Permit` / `Permit2`), o verificador decodifica o calldata/EIP-712, executa simulação EVM local (Antes vs Depois de saldo e permissões) e a **Lina** traduz o efeito em 1–2 frases em português (`baixo`, `atenção`, `perigo`).
