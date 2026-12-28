from pathlib import Path


def test_runtime_image_provides_repository_protocol_root_for_adapters():
    dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
    assert "COPY protocol/ /protocol/" in dockerfile


def test_runtime_image_includes_packaged_frontend_dist():
    dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
    assert "COPY frontend/dist/ /app/frontend/dist/" in dockerfile
