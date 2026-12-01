FROM node:24-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/* \
  && useradd --create-home --uid 10001 verity

WORKDIR /app

COPY package.json package-lock.json .npmrc ./
COPY apps/api/package.json apps/api/
COPY apps/site/package.json apps/site/
COPY packages/shared/package.json packages/shared/
COPY contracts/package.json contracts/
COPY lab/package.json lab/

RUN npm ci

COPY . .
RUN npm run build -w @verity/shared && npm run build -w @verity/api \
  && chown -R verity:verity /app

USER verity

ENV API_HOST=0.0.0.0
ENV API_PORT=3000
ENV DATABASE_PATH=/tmp/verity.db

EXPOSE 3000

CMD ["node", "apps/api/dist/index.js"]
