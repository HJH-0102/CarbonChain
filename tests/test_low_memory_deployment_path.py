from pathlib import Path
import importlib.util


ROOT = Path(__file__).resolve().parents[1]


def _validator_module():
    path = ROOT / "deployment/scripts/validate-frontend-dist.py"
    spec = importlib.util.spec_from_file_location("validate_frontend_dist", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_source_deployment_builds_frontend_before_api_image():
    guide = (ROOT / "docs/deployment.md").read_text(encoding="utf-8")
    frontend_build = guide.index("(cd frontend && npm ci && npm run build)")
    artifact_validation = guide.index("python deployment/scripts/validate-v4-artifacts.py")
    api_build = guide.index("docker compose --env-file .env.cleanroom build api")
    assert frontend_build < artifact_validation < api_build


def test_besu_default_heap_fits_the_low_memory_validator_limit():
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    assert "mem_limit: 256m" in compose
    assert "BESU_OPTS: ${BESU_OPTS:--Xms32m -Xmx96m -XX:+UseG1GC}" in compose


def test_api_image_keeps_zk_runtime_without_frontend_build_stage():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "AS zk-runtime" in dockerfile
    assert "npm ci --omit=dev" in dockerfile
    assert "COPY --from=zk-runtime /usr/local/bin/node" in dockerfile
    assert "RUN npm run build" not in dockerfile
    assert "COPY --from=zk-runtime /zk/node_modules" in dockerfile


def test_frontend_manifest_order_uses_posix_relative_paths(tmp_path):
    dist = tmp_path / "dist"
    for relative in ("assets/china.js", "assets/ChinaMap.js", "assets/EarthView.js", "assets/index.js"):
        path = dist / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative, encoding="utf-8")

    module = _validator_module()
    ordered = [path.relative_to(dist).as_posix() for path in module.canonical_dist_files(dist)]

    assert ordered == [
        "assets/ChinaMap.js",
        "assets/EarthView.js",
        "assets/china.js",
        "assets/index.js",
    ]
