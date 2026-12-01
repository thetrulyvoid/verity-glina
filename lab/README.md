# Laboratório local

O laboratório existe para o time atacar e corrigir **a própria cópia** do Verity. Ele sobe só com Docker e só escuta em `127.0.0.1`.

A branch `lab/vulnerable` vai concentrar o código deliberadamente frágil. Essa branch **não deve ser publicada** nem enviada ao remoto. A linha principal nasce segura e continua sendo o baseline.

## Subir a API

Na raiz do repositório:

```bash
docker compose -f lab/docker-compose.yml up --build
```

A API fica em `http://127.0.0.1:3000`. Não há serviço exposto para outras máquinas.

## Carga

Com a API no ar, ainda na raiz:

```bash
npm run load -w @verity/lab
```

O script recusa qualquer URL que não seja `localhost` ou `127.0.0.1`. O padrão é `http://127.0.0.1:3000/health`. Para outro caminho local:

```bash
LOAD_URL=http://127.0.0.1:3000/health npm run load -w @verity/lab
```

Não aponte este script para um host remoto.
