FROM node:22.23.2-slim AS zk-runtime
WORKDIR /zk
COPY zk/package.json zk/package-lock.json ./
RUN npm ci --omit=dev

FROM python:3.13-slim

WORKDIR /app
COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --index-url https://pypi.org/simple -r /app/requirements.txt

COPY backend/ /app/
RUN rm -f /app/seed_data.py
COPY frontend/dist/ /app/frontend/dist/
COPY phase4/ /app/phase4/
COPY protocol/ /app/protocol/
COPY protocol/ /protocol/
COPY --from=zk-runtime /usr/local/bin/node /usr/local/bin/node
COPY zk/package.json zk/package-lock.json /app/zk/
COPY --from=zk-runtime /zk/node_modules /app/zk/node_modules
COPY zk/artifacts/CarbonChainZKProductPolicyTemplateV2.json /app/zk/artifacts/CarbonChainZKProductPolicyTemplateV2.json
COPY zk/artifacts/CarbonChainZKProductSetupV2.json /app/zk/artifacts/CarbonChainZKProductSetupV2.json
COPY zk/artifacts/product-setup-v2/ /app/zk/artifacts/product-setup-v2/
COPY zk/scripts/commitment_reference.js /app/zk/scripts/commitment_reference.js
COPY zk/scripts/runtime_smoke.cjs /app/zk/scripts/runtime_smoke.cjs
COPY migrations/ /app/migrations/
COPY alembic.ini /app/alembic.ini
COPY contracts/ /contracts/
RUN mkdir -p /app/certificates

EXPOSE 8000 8011
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "info"]
