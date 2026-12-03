# Protocolo de Verificação e Selos Oficiais — Verity4Glina

Cenário fictício (Hacklab Glina 2026 — Desafio 10). O objetivo deste protocolo é permitir que qualquer investidor verifique **em até 10 segundos** se uma mensagem, link, carteira, documento PDF, áudio ou assessor em ligação pertence à Glina.

## 1. Papéis On-Chain (`AccessControl`)

Há três papéis no contrato [`RegistroOficial.sol`](../contracts/contracts/RegistroOficial.sol). A conta administradora pode acumular os outros dois, mas cada ação exige o papel certo:

| Papel | O que faz |
| --- | --- |
| Administrador (`DEFAULT_ADMIN_ROLE`) | Concede e retira os outros papéis. Não publica e não assina só por ser administrador. |
| Assinatura (`SIGNER_ROLE`) | Assina o documento JSON da lista oficial. O endereço fica no campo `signer`. |
| Publicação (`PUBLISHER_ROLE`) | Grava na cadeia o hash de um documento e só pode nomear um `signer` que possua `SIGNER_ROLE`. |

Quem assina e quem publica podem ser contas distintas. As duas precisam concordar: a assinatura prende o conteúdo da lista, e a publicação prende o hash `keccak256` na blockchain.

## 2. O que é assinado e canonicalizado

- O documento JSON traz `version`, `issuedAt`, `validUntil`, `entries[]`, `signer` e `signature`.
- Entra no hash tudo isso, exceto `signature`. As chaves são ordenadas recursivamente em todos os níveis, preservando a ordem de `entries[]`, e o hash é `keccak256` dos bytes UTF-8.
- `issuedAt` e `validUntil` são instantes ISO-8601 em segundos inteiros (compatíveis com `uint64 validUntil` em Unix seconds na cadeia).
- A assinatura do registro é EIP-191 sobre os 32 bytes do hash (`personal_sign` do hash cru, 65 bytes), verificada por `recoverRegistrySigner` e `assessCommitment`.

## 3. Duas Revogações (Entrada vs Versão)

- **Entrada revogada (`status: "revoked"` no documento):** apenas aquele canal/domínio saiu da lista. As demais entradas ativas da mesma versão continuam oficiais.
- **Versão revogada (`revoke(version, reason)` no contrato):** freio de emergência (Kill-Switch). Retira a versão inteira de circulação e rebaixa todas as consultas dessa versão para `cannot_confirm`.

## 4. Os Três Estados do Verificador

O verificador **nunca** exibe "seguro" ou "golpe comprovado". Ele responde exclusivamente em três estados auditáveis:

| Estado | Significado | Ação recomendada ao investidor |
| --- | --- | --- |
| `recognized` | Versão utilizável (assinatura válida, hash e validade conferindo, não revogada) e entrada igual com `status: "active"`. | Prosseguir conferindo os caracteres e o contexto da solicitação. |
| `not_recognized` | Versão utilizável com entrada ausente, `status: "revoked"` ou sinais de imitação (homógrafo, typosquatting, engenharia social). | Parar imediatamente. Não clicar, não enviar dados e não assinar transações. |
| `cannot_confirm` | Versão revogada on-chain, fora da validade, assinatura inválida, hash divergente ou texto genérico sem identificador. | Não assumir que é oficial; consultar diretamente `https://glina.example/comunicados`. |

## 5. Selos Anti-Impersonation, Forense Client-Side e Firewall Web3

1. **Comunicados Oficiais Assinados (`OfficialCommunique` EIP-712):** comunicados assinados vinculados à versão do registro (`COM-YYYY-NNN`).
2. **Handshake Anti-Deepfake para Ligações e Áudios (`AdvisorSessionHandshake` EIP-712):** código dinâmico curto (`GLINA-XXXX`) + QR Code SVG válido por **120 segundos** para o investidor validar o assessor ao vivo.
3. **Auditoria Forense Client-Side de PDFs e Áudios (Zero Upload):** calcula `SHA-256` via Web Crypto API no navegador e inspeciona metadados (`/JS`/`/OpenAction`, `/ModDate`, encoders/marcadores de síntese, blocos **C2PA/JUMBF**) sem enviar o arquivo sensível ao servidor.
4. **Firewall Web3 pré-assinatura:** decodifica calldata (incluindo `multicall` recursivo) e EIP-712 (`Permit`), classifica o risco e mostra o resumo da **Lina** (`baixo`, `atenção`, `perigo`). A tabela de saldo parte de valores fictícios. A leitura do saldo e da permissão na cadeia, antes e depois, continua pendente. Ver [`limites-verificador.md`](limites-verificador.md).
