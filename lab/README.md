# Laboratório Local (Red Team vs Blue Team)

O laboratório existe para atacar e defender **exclusivamente a própria cópia** do sistema fictício **Portal do Atualizador Glina** em `127.0.0.1`.

- `lab/vulnerable-app` (`127.0.0.1:4001`): contém propositalmente as 6 falhas de treino (SQLi, quebra de autorização + segredo exposto, senha em claro/sessão previsível, Stored XSS + Path Traversal, sem rate limit, sem SIEM). **Nunca use em produção.**
- `lab/hardened-app` (`127.0.0.1:4002`): espelho com exatamente as mesmas funções de negócio, mas 100% blindado.
- `apps/api`: permanece 100% blindada em todos os momentos.

## Executar a suíte Red vs Blue + gerar relatório

```bash
npm run lab:verify -w @verity/lab
```

Gera `apps/api/data/lab-report.json` e `docs/relatorio-laboratorio.md` com evidências reais de exploração vs bloqueio e teste de carga `autocannon`.

## Subir no Docker (apenas `127.0.0.1`)

```bash
docker compose -f lab/docker-compose.yml up --build
```
