# Checklist de entrega

Comparação do repositório com o que um edital de hackathon deste tipo pede na submissão. Nada aqui foi publicado ou enviado em nome do time. Não há comprovação de inscrição na plataforma do Hacklab.

| Item | No repositório | Fora do repositório |
| --- | --- | --- |
| Código da solução | Sim. Monorepo neste Git | Tornar o remoto público é ação do time |
| Demo sem instalar, configurar ou entrar | Não. `npm run demo:live` exige Node, dependências e sobe serviços locais. A página de incidente pede operador ou token para revogar | Uma URL pública sem login não está configurada |
| Vídeo ou slides públicos | Não há arquivo de vídeo nem slides no Git | Gravação e publicação ficam com o time |
| Documentação técnica | Sim: `README.md`, `docs/protocolo.md`, `docs/arquitetura-e-stack.md`, `docs/relatorio-laboratorio.md`, `docs/limites-verificador.md` | — |
| Dados fictícios | Sim. Domínios `.example`, chaves de 32 bytes marcadas como placeholder, laboratório só em `127.0.0.1` | — |
| Tecnologias e licenças | Sim. `README.md`, `package.json` e `LICENSE` (MIT) | — |
| Declaração de uso de IA | Sim. Seção 8 do `README.md` | — |
| Submissão na plataforma do evento | Não comprovada neste Git | Envio é ação externa |

Rede pública Sepolia: o script `deploy:sepolia` existe. Nenhuma implantação pública está registrada neste repositório.

| Item técnico ainda em aberto | O que o código faz | Leitura se a banca exigir o estado real |
| --- | --- | --- |
| Saldo e permissão antes/depois da transação | Decodificação, classificação, `eth_call` e tabela com 10 ETH e 10000 gUSD fictícios | Continua pendente. Ver `docs/limites-verificador.md` |
| `POST /publish` do laboratório na rede pública | Não. O alvo chama `RegistroOficial` só no Hardhat local, chainId 31337, e a suíte encerra o nó | Sepolia continua sem deploy |
