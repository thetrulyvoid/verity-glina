# Roteiro de Demonstração para a Banca (Verity Glina)

Guia rápido de apresentação usando dados 100% fictícios e nó EVM local determinístico.

1. **T+0 — O Problema em 10 Segundos (`/`)**:
   - Colar mensagem longa de WhatsApp misturando link oficial com carteira falsa e pressão de urgência (`m30`). Mostrar extração automática e resposta da Lina.
   - Testar PDF/áudio **100% no navegador** (zero upload): mostrar cálculo SHA-256 + detecção de script embutido `/JavaScript` ou marcador de síntese de voz.
   - Gerar e validar **Código de Sessão Dinâmico (120s)** para provar identidade de assessor em ligação contra deepfake de voz.
2. **T+5 — Firewall Web3 Pré-Assinatura (`/carteira`)**:
   - Comparar depósito legítimo no `MockGlinaVault` (`baixo`) contra `approve(MaxUint256)` e `EIP-712 Permit` para `MockDrainer` (`perigo`). Mostrar diff **Saldo Antes → Depois** e **Permissões Antes → Depois**.
3. **T+10 — Arena Red Team vs Blue Team (`/laboratorio`)**:
   - Mostrar resultados ao vivo de `npm run lab:verify -w @verity/lab`: as 6 falhas exploradas em `lab/vulnerable-app` (`:4001`) e 100% bloqueadas em `lab/hardened-app` (`:4002`), além do teste de carga DDoS com `autocannon`.
4. **T+15 — War Room dos 30 Minutos + Kill-Switch (`/incidente`)**:
   - Simular rajada no Mini-SIEM, acompanhar alertas em tempo real e acionar o Kill-Switch (`revoke`) refletindo imediatamente em `POST /verify`.
5. **T+20 — Protocolo & Benchmark Científico (`/protocolo`)**:
   - Exibir a matriz de confusão do benchmark de 40 casos (`FPR = 0%`, `Recall = 100%`) e o Bookmarklet multicanal.
