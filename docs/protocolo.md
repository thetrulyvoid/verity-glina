# Protocolo do registro oficial

Esqueleto da Fase 1. O cenário é fictício.

## O que o registro contém

Um documento JSON assinado descreve a lista vigente:

- `version`: inteiro positivo
- `issuedAt` e `validUntil`: data e hora em ISO-8601
- `entries[]`: `{ type, value, label, status }`
  - `type`: `domain`, `wallet` ou `channel`
  - `status`: `active` ou `revoked`
- `signer`: endereço de quem assina
- `signature`: assinatura de 65 bytes em hexadecimal

## Canonicalização e hash

1. A assinatura sai do documento.
2. O restante vira JSON com as chaves ordenadas em todos os níveis. A ordem das entradas é preservada.
3. O hash é `keccak256` desses bytes UTF-8.

O contrato não guarda a lista. Ele guarda a versão, o hash e a validade.

## Publicação

`publish(version, registryHash, validUntil)` só pode ser chamada por quem tem `PUBLISHER_ROLE`.

- A versão `0` e o hash vazio são recusados.
- A mesma versão não pode ser publicada de novo.
- `latest()` devolve a maior versão publicada.

## Revogação

`revoke(version, reason)` marca a versão como revogada e guarda um motivo de até 280 bytes. A versão continua consultável por `get(version)`.

## O que o verificador responde

| Estado           | Significado nesta fase                                                                                                             |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `recognized`     | O valor é igual a uma entrada ativa do registro de exemplo.                                                                        |
| `not_recognized` | Não há entrada ativa igual, a entrada foi revogada, ou o domínio só se parece com um canal da lista.                               |
| `cannot_confirm` | O registro está fora da validade, o valor não pôde ser lido, ou uma mensagem cita canais conhecidos sem ser ela mesma uma entrada. |

A resposta não usa “seguro” nem “golpe comprovado”.

## TODO

- Conferir a assinatura e o hash publicado na Sepolia.
- Tratar uma versão revogada no contrato como fonte da resposta, não só o arquivo de exemplo.
- Definir quem pode receber `PUBLISHER_ROLE` além da conta administradora.
