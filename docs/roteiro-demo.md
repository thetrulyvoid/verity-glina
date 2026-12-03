# Roteiro de Demonstração para a Banca (Verity4Glina)

Guia rápido de apresentação usando dados 100% fictícios e nó EVM local determinístico.

## Subir o ambiente completo em 1 comando

```bash
npm run demo:live
```

Esse comando compila o monorepo, sobe o nó EVM local (`127.0.0.1:8545`), implanta `RegistroOficial.sol` + mocks, publica a versão 1 on-chain, inicia a API NestJS (`127.0.0.1:3000`) e o site Astro (`127.0.0.1:4321`) e valida o smoke test ao vivo.

## Fluxo de 5 Minutos para a Banca

1. **T+0 — O Problema em 10 Segundos (`/`):**
   - Testar mensagem longa de WhatsApp misturando link oficial com carteira falsa (`WhatsApp Misto`). Mostrar extração automática e resposta da Lina.
   - Testar PDF adulterado com `/JavaScript` e áudio com marcador de síntese **100% no navegador** (zero upload).
   - Gerar **Código de Sessão Dinâmico + QR Code SVG (120s)** na aba *Assessor em Ligação* para provar identidade contra deepfake de voz.
   - Clicar em **"Reportar Tentativa à Glina (War Room)"** ou **"Baixar Dossiê de Evidência (JSON)"**.
2. **T+1:30 — Firewall Web3 Pré-Assinatura (`/carteira`):**
   - Comparar depósito legítimo no `MockGlinaVault` (`baixo`) contra `approve(MaxUint256)`, `EIP-712 Permit` e **Multicall oculto** (`multicall` escondendo `approve` ilimitado dentro de um `claimReward`).
   - Mostrar a tabela ilustrada de saldo e a permissão ilustrada. Dizer que os números partem de 10 ETH e 10000 gUSD fixos. A leitura do saldo real antes e depois continua pendente.
3. **T+2:45 — Arena Red Team vs Blue Team (`/laboratorio`):**
   - Mostrar a tabela sem EVM e dizer que ela não escreve no contrato. Abrir a seção "Publicação on-chain": a conta de leitura no alvo frágil muda `latest()`, a conta sem papel no blindado recebe 403 e `latest()` fica igual, e o admin do blindado publica. O nó da suíte escuta só em `127.0.0.1` e é encerrado no fim. A rajada curta de `autocannon` não cobre qualquer negação de serviço.
4. **T+3:45 — War Room dos 30 Minutos + Kill-Switch (`/incidente`):**
   - Mostrar o alerta reportado pelo investidor já aparecendo no **Mini-SIEM**, acionar o **Kill-Switch** (`glina-demo-admin-2026` no modo apresentação) e provar na hora que `POST /verify` rebaixa para `cannot_confirm`.
5. **T+4:30 — Protocolo, Benchmark & Esteira DevSecOps (`/protocolo` e `.github/workflows/`):**
   - Exibir a matriz do conjunto curado de 40 casos e dizer que os erros conhecidos estão em `docs/mensagens-adversariais.json`. Mostrar o bookmarklet e os workflows em `.github/workflows/`.
