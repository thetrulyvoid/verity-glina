# Protocolo do registro oficial

Regras fechadas. O cenário é fictício. A API ainda não aplica todas estas regras na consulta.

## Papéis

Há três papéis. A conta administradora pode acumular os outros dois. O contrato mesmo assim exige o papel certo em cada ação.

| Papel                         | O que faz                                                                                                                 |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Administrador                 | Concede e retira os outros papéis. Não publica e não assina só por ser administrador.                                     |
| Assinatura (`SIGNER_ROLE`)    | Assina o documento da lista. O endereço fica no campo `signer`.                                                           |
| Publicação (`PUBLISHER_ROLE`) | Grava na cadeia o hash de um documento. Só pode nomear um `signer` que tenha o papel de assinatura na hora da publicação. |

Quem assina e quem publica podem ser contas diferentes. As duas precisam concordar: a assinatura prende o conteúdo, a publicação prende o hash.

## O que é assinado

O documento JSON traz `version`, `issuedAt`, `validUntil`, `entries`, `signer` e `signature`.

Entra no hash tudo isso, menos `signature`. O JSON canônico ordena as chaves em todos os níveis e preserva a ordem das entradas. O hash é `keccak256` desses bytes UTF-8.

`issuedAt` e `validUntil` são instantes ISO-8601 em segundos inteiros. A cadeia guarda `validUntil` como Unix em segundos. Os dois valores têm de ser o mesmo instante.

A assinatura é EIP-191 sobre os 32 bytes do hash (`personal_sign` do hash cru, com o prefixo Ethereum). Ela tem 65 bytes. Ela confere quando o endereço recuperado é o `signer`.

## O que vai para a cadeia

O contrato não guarda a lista. Para cada versão ele guarda:

- o hash
- a validade em segundos
- o endereço de quem assinou
- se a versão foi revogada, e o motivo de até 280 bytes

A lista, os rótulos e a assinatura ficam fora da cadeia. O hash compromete esse conteúdo: outro JSON não produz o mesmo hash.

## Duas revogações

Elas não fazem a mesma coisa.

- **Entrada revogada** (`status: "revoked"` no documento). Aquele canal saiu da lista. A versão continua utilizável, e as outras entradas ativas continuam oficiais. É assim que um domínio antigo deixa de ser oficial sem apagar o restante.
- **Versão revogada** (`revoke` no contrato). A publicação inteira foi retirada. Nada daquela versão pode ser tratado como oficial, nem uma entrada ativa. O registro continua legível. Isso é o freio de emergência, não o jeito normal de aposentar um canal.

Uma versão nova é o caminho normal de atualizar a lista.

Uma entrada só pode ser tratada como oficial quando as duas coisas são verdade: a versão está utilizável (assinatura válida, hash igual ao da cadeia, mesmo assinante, mesma validade, dentro do prazo, não revogada) e o `status` da entrada é `active`.

## O que o verificador deve concluir

| Situação                                                                           | Resposta         |
| ---------------------------------------------------------------------------------- | ---------------- |
| Versão utilizável e entrada ativa igual                                            | `recognized`     |
| Versão utilizável e entrada revogada, ausente ou só parecida                       | `not_recognized` |
| Versão revogada, fora do prazo, assinatura inválida ou hash diferente do publicado | `cannot_confirm` |

A resposta não usa “seguro” nem “golpe comprovado”.

## O que ainda não está ligado

O `POST /verify` ainda lê o arquivo de exemplo e não consulta o contrato. O arquivo de exemplo já segue este protocolo: está assinado pela chave fictícia `0x0000…0001` do `.env.example`, que não é uma carteira de verdade.

O operador publica com `npm run publish:local`. O comando lê a lista, assina, grava a versão no SQLite e chama `publish` com o hash na rede simulada do Hardhat. A Sepolia continua só no script de implantação, até haver URL e chave de teste no `.env`. A rota `/admin` ainda não publica.
