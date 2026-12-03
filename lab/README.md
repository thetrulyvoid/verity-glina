# Laboratório Local (Red Team vs Blue Team)

O laboratório ataca e defende somente a própria cópia do **Portal do Atualizador Glina** em `127.0.0.1`. Não usa Sepolia, rede pública, carteira real nem saldo de ativo.

## Dois modos

- **Sem EVM.** `lab/verify-lab.mjs` sobe os dois processos em portas efêmeras e prova as falhas locais. `lab/lab.test.mjs` chama essa suíte. `POST /publish` sem nó responde `published: false`. Esse modo não prova escrita no contrato.
- **Com o nó local.** `lab/chain-suite.mjs` sobe `hardhat node --hostname 127.0.0.1` numa porta livre, implanta `RegistroOficial` e encerra o nó no `finally`, também quando a suíte lança erro. O chainId aceito é 31337. Outro host de RPC é recusado.

O Docker em `:4001` e `:4002` é opcional e não é o que as suítes medem. `apps/api` não contém o código frágil. A demo `npm run demo:live` usa outro nó, em `127.0.0.1:8545`, para a API.

## Publicação

`POST /publish` envia `publish(uint64 version, bytes32 registryHash, uint64 validUntil, address signer)`.

O construtor entrega `DEFAULT_ADMIN_ROLE`, `PUBLISHER_ROLE` e `SIGNER_ROLE` à primeira conta desbloqueada do nó. O endereço medido nesta máquina local é o da conta padrão do Hardhat; a chave não está no repositório e o saldo existe só nesse processo.

- No alvo frágil, qualquer sessão autenticada usa essa conta publicadora. Uma conta de leitura altera `latest()`.
- No alvo blindado, a sessão precisa ser `admin` e a conta do nó precisa ter `PUBLISHER_ROLE`. Sem isso a resposta é 403 e o contrato não muda.
- Hash zero ou mal formado, versão 0, versão já publicada, revert da transação e RPC fechado respondem `published: false`.
- `chain_log` só recebe versão, hash e hash da transação depois do recibo com sucesso.

## Comandos

```bash
npm test -w @verity/lab
npm run lab:verify -w @verity/lab
```

O segundo comando gera `apps/api/data/lab-report.json` e `docs/relatorio-laboratorio.md`, com commit-base, árvore suja ou limpa, e a impressão digital dos arquivos da suíte. Os números on-chain saem dessa execução.

A rajada `autocannon` dura 2 segundos em `/health` do alvo blindado. `lab/load.mjs` é outro script e recusa host fora de `localhost` e `127.0.0.1`.

## Docker opcional

```bash
docker compose -f lab/docker-compose.yml up --build
```

Sem `chain` no processo, `POST /publish` não alega publicação.
