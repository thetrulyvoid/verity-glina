# Limites do verificador e da carteira

Medido no código de `packages/shared/src/heuristics.ts` e `apps/api/src/wallet/wallet-analyzer.ts`. Números do conjunto curado só valem para `docs/mensagens-sinteticas.json`. Eles não foram copiados para o conjunto adversarial.

## O que cada status significa

- `recognized`: o valor coincide com uma entrada ativa da lista vigente. Não quer dizer que a mensagem ou o investimento seja seguro.
- `not_recognized`: não há entrada ativa correspondente, ou há sinal de risco. Não quer dizer golpe comprovado.
- `cannot_confirm`: a assinatura, o prazo, a revogação da versão ou a falta de canal verificável impedem uma conclusão.

## Conjunto de 40 casos

`GET /verify/benchmark` lê `docs/mensagens-sinteticas.json`. O gate do CI exige falso positivo até 5% e recall de pelo menos 90%. Esse arquivo foi escrito para as regras do motor. Um acerto nele não prova o mesmo resultado em texto livre.

## Conjunto adversarial

Arquivo: `docs/mensagens-adversariais.json`. Teste: `packages/shared/src/heuristics.test.ts` (`shows remaining limits on a separate adversarial set`).

| ID | Esperado | O que o motor faz | Consequência |
| --- | --- | --- | --- |
| a01 | legítimo | Marca suspeito porque junta “URGENTE” e “pague hoje” | Uma cobrança comum pode parecer golpe |
| a02 | legítimo | Qualquer link fora da lista vira não reconhecido | Um boleto de outro assunto entra como positivo |
| a03 | suspeito | Frase vaga, sem link e sem as palavras da lista, fica `cannot_confirm` | Um convite genérico passa sem alerta |
| a04 | suspeito | Pedido de seed phrase é detectado | Acerto nesse padrão |

a01 e a02 são falsos positivos. a03 é falso negativo. a04 é acerto. O teste exige esses quatro resultados. Se o motor mudar, o teste quebra em vez de a documentação inventar o número.

## Carteira

Os seis cenários em `apps/api/src/wallet/wallet-scenarios.ts` trazem contrato, função, parâmetros, uma permissão ilustrada, autorização ilimitada e destino fora da lista.

`buildWalletStateDiff` em `apps/api/src/wallet/wallet-analyzer.ts` parte de 10 ETH e 10000 gUSD fixos e aplica o valor decodificado. A permissão ilustrada começa em 0.

`ChainGatewayService.simulateCall` faz `eth_call` quando há RPC. O campo `simulationSource` fica `evm_local` se a chamada não lança erro, e `static_fallback` se não há nó ou a chamada falha. Esse booleano não preenche a tabela. Não há `debug_traceCall`, state override nem leitura de `balanceOf` ou `allowance` antes e depois.

A página `/carteira` mostra essa diferença no resultado.

Se “simulação da transação” significar o saldo e as permissões reais antes e depois da chamada, esse requisito continua pendente. O que existe é decodificação, classificação, `eth_call` e a tabela ilustrativa.

## Publicação do laboratório e publicação na API

`POST /publish` dos dois alvos chama `publish` em `RegistroOficial` quando recebe um nó local. O sucesso exige o recibo. `chain_log` guarda a versão, o hash e o hash da transação só depois disso. Sem `chain`, a resposta é `published: false` e `chain_unavailable`.

`lab/lab.test.mjs` roda a suíte sem EVM. Ela não prova publicação. `lab/chain-publish.test.mjs` e `npm run lab:verify -w @verity/lab` sobem um Hardhat só em `127.0.0.1`, implantam o contrato e encerram o processo mesmo se a suíte lançar erro. O chainId aceito é 31337. Outro host de RPC é recusado.

A demo `npm run demo:live` sobe outro nó em `127.0.0.1:8545` para a API. A Sepolia não entra nesse fluxo. A leitura de saldo real continua pendente: esta integração publica só metadados fictícios do registro.
