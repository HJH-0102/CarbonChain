# 从源码部署 CarbonChain

## Prerequisites

- Linux x86-64 with Docker Engine and Docker Compose v2
- Node.js 22 and npm to build the frontend
- Python 3.13 for host-side provisioning and deployment tools
- Nginx on the public host

Install deployment dependencies in an isolated environment:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r backend/requirements.txt
```

## Standard Empty-System Deployment

The standard deployment path creates an operational CarbonChain system with
an empty business database. It does not require, import, or execute the
`seed/final-demo/` tools. After migration and system bootstrap, zero batteries,
certificates, EvidencePackages, and ZK proof records is the expected state.

1. Create a local deployment environment and fresh identities. This command is for clean-room, development, and competition acceptance systems. Production operators must provision equivalent secrets through their secret manager and must not reuse these test identities.

```sh
python deployment/scripts/provision-cleanroom.py --project-name carbonchain-cleanroom
```

The command creates ignored files under `.runtime/` and `.env.cleanroom`. It generates separate validator, governance, relayer, organization business, and regulator certificate-issuer identities. It never prints private values.

Before starting QBFT, validate that every generated validator key and data
directory is owned by the effective Besu application identity, has private
POSIX permissions, is readable through the default `besu-entry.sh`, and that
`/data` is writable by that identity. This command must pass before the
validator `up` command.

```sh
python deployment/scripts/validate-besu-validator-keys.py \
  --root .runtime \
  --public-dir .runtime/besu-public \
  --image hyperledger/besu:26.9.0
```

2. Build the frontend and validate the deployment inputs.

```sh
(cd frontend && npm ci && npm run build)
docker compose --env-file .env.cleanroom config --quiet
python deployment/scripts/validate-v4-artifacts.py
docker compose --env-file .env.cleanroom build api
```

The API image serves the frontend from `frontend/dist`. The source tree supplies
the V4 contract and setup-v2 verifier artifacts used by this installation.

The ZK policy file is intentionally absent until `finalize-zk-product-policy.py`
completes. Compose uses a fail-closed long bind mount for the API and signer
services, so starting them before policy finalization fails without creating a
directory at the policy path. Do not pre-create an empty policy placeholder.

Developers and release builders may use Node.js >=22.23.2 and npm to rebuild
the frontend and V4 artifacts from source before creating a new release. The
legacy `zk/scripts/compile_verifier.js` path is developer tooling only; the
standard product deployment uses the packaged setup-v2 artifact.

3. Start the fresh database and four-node QBFT network after the validator-key
preflight above has passed.

```sh
docker compose --env-file .env.cleanroom up -d postgres validator-regulator validator-manufacturer validator-operator validator-recycler
```

4. Migrate the empty database to the canonical head. The dedicated
`migration` service uses the API image but has only the database connection
and migration command. It has no API port, ZK policy mount, signer secret,
keystore, JWT, or relayer key. The policy path remains absent during this
step.

```sh
docker compose --env-file .env.cleanroom run --rm migration
docker compose --env-file .env.cleanroom run --rm migration alembic current
```

The expected head is `c41d7e8a9b20`.

Confirm that `.runtime/CarbonChainZKProductPolicyV2.json` is still absent
after migration. Do not start API or signers until after contract deployment,
ZK policy finalization, public runtime configuration application, and runtime
configuration validation. The policy file is intentionally absent until
finalization.

5. Deploy `CarbonPassportRegistryV4` and the current setup-v2 Groth16 verifier. The governance key is read from its file and is not printed. Repeat `--rpc` for every trusted validator RPC.

```sh
python deployment/scripts/deploy-contracts.py \
  --rpc http://127.0.0.1:18545 \
  --rpc http://127.0.0.1:18546 \
  --rpc http://127.0.0.1:18547 \
  --rpc http://127.0.0.1:18548 \
  --governance-key-file .runtime/secrets/governance.key \
  --relayer-address "$(cat .runtime/secrets/relayer.address)"
```

The command requires status-1 receipts, deploys the current setup-v2 verifier from `zk/artifacts/product-setup-v2/verifier-deploy.json`, validates its artifact identity before submission, verifies identical runtime code on all supplied RPCs, and writes public identities to `.runtime/deployment-identities.json` and `.runtime/deployment-public.env`. Finalize the local ZK policy from that deployment result before starting API or signers. The finalizer writes the generated public policy and environment values; normal deployment never regenerates the accepted Groth16 setup.

```sh
python deployment/scripts/finalize-zk-product-policy.py \
  --verifier "$(python -c 'import json; print(json.load(open(".runtime/deployment-identities.json"))["zkVerifier"]["address"])')" \
  --chain-id "$(python -c 'import json; print(json.load(open(".runtime/deployment-identities.json"))["chainId"])')" \
  --deployment-identities .runtime/deployment-identities.json \
  --output .runtime/CarbonChainZKProductPolicyV2.json \
  --env-output .runtime/zk-policy.env
```

Apply both generated public overlays to the clean-room env file with the
canonical atomic command below. It preserves the generated private values,
applies only public deployment identities, and points Compose at the finalized
host-side policy file. No shell `source` step or manual merge is required.

```sh
python deployment/scripts/apply-public-runtime-config.py \
  --env-file .env.cleanroom \
  --deployment-env .runtime/deployment-public.env \
  --policy-env .runtime/zk-policy.env \
  --policy-file .runtime/CarbonChainZKProductPolicyV2.json
```

Validate the resulting values before starting any API, relayer, or signer:

```sh
python deployment/scripts/validate-runtime-config.py \
  --env-file .env.cleanroom \
  --policy-file .runtime/CarbonChainZKProductPolicyV2.json
```

This rejects zero addresses, placeholder policy digests, missing finalized
policy files, and any policy/configuration mismatch. Compose mounts the same
finalized policy read-only at `/runtime/zk/CarbonChainZKProductPolicyV2.json`
for every API and signer container.

Persist the public trusted target used by the relayer after the public settings
have been applied. Use the same database URL configured for the API; no key is
read by this command.

```sh
python deployment/scripts/run-with-cleanroom-db.py \
  --env-file .env.cleanroom -- \
  python deployment/scripts/bootstrap-chain-runtime.py \
  --rpc http://127.0.0.1:18545 \
  --network-id carbonchain-v4 \
  --deployment-id generated-after-deploy
```

6. Bootstrap the public organization/key registry, then start the isolated signers, API, and relayer. The runtime validation above must pass first.

```sh
python deployment/scripts/run-with-cleanroom-db.py \
  --env-file .env.cleanroom -- \
  python deployment/scripts/bootstrap-public-registry.py \
  --registry .runtime/besu-public/organization-signing-registry.json
```

```sh
docker compose --env-file .env.cleanroom up -d signer-regulator signer-supplier signer-manufacturer signer-logistics signer-operator signer-second-life signer-recycler api relayer
```

7. Install the one host Nginx configuration and run health checks.

```sh
sudo deployment/scripts/install-nginx.sh
deployment/scripts/healthcheck.sh
```

If direct access by the server IP returns an Nginx 404/500 while localhost
returns 200, inspect the active virtual hosts before changing CarbonChain:

```sh
sudo nginx -T | grep -nE 'server_name|root|listen 80|listen 443'
```

Set the Nginx virtual host and public base URL for your own deployment.
Apply configuration changes with `sudo nginx -t && sudo systemctl reload nginx`.

Fresh deployments produce addresses different from the production reference deployment. Validator, signer, relayer, and governance keys must all remain distinct. No database dump, production key, password, private witness, Evidence salt, or ZK salt is required or permitted in this repository.

Before creating any disposable acceptance records, verify the empty business
state from the fresh PostgreSQL container:

```sh
docker compose --env-file .env.cleanroom exec -T postgres psql -U carbonchain -d carbonchain_green -Atc \
  "select 'batteries=' || count(*) from batteries; select 'certificates=' || count(*) from certificate_requests; select 'evidence=' || count(*) from evidence_packages; select 'zk=' || count(*) from zkp_proofs;"
```

The expected output is `batteries=0`, `certificates=0`, `evidence=0`, and
`zk=0`. Minimal disposable records used to prove the application capabilities
must be created only after this check and must remain in the isolated
acceptance installation.

8. Create the three standard regulator accounts exactly once. This step does
not create enterprise accounts, batteries, certificates, or other demo data.
The command refuses to replace existing regulator accounts.

```sh
python deployment/scripts/run-with-cleanroom-db.py \
  --env-file .env.cleanroom -- \
  python deployment/scripts/bootstrap-initial-regulator.py
```

Enter and confirm a password of at least 12 characters at the terminal. The bootstrap
creates `admin`, `admin1`, and `admin2` with scopes `super_admin`,
`certificate_auditor`, and `lifecycle_auditor`, respectively.
