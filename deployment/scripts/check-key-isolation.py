"""Acceptance-only check of organization key isolation in a Compose project."""
import argparse
import json
import subprocess
from pathlib import PurePosixPath


def docker(*arguments):
    return subprocess.check_output(["docker", *arguments], text=True).strip()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", required=True)
    args = parser.parse_args()
    ids = docker("ps", "-q", "--filter", f"label=com.docker.compose.project={args.project}").splitlines()
    containers = json.loads(docker("inspect", *ids)) if ids else []
    services = {item["Config"]["Labels"]["com.docker.compose.service"]: item for item in containers}
    expected = {"api", "relayer", "signer-regulator", "signer-supplier", "signer-manufacturer",
                "signer-logistics", "signer-operator", "signer-second-life", "signer-recycler"}
    assert expected <= services.keys(), "required containers missing"
    secret_dirs = {}
    for service in sorted(expected):
        if not service.startswith("signer-"):
            continue
        item = services[service]
        mounts = [mount for mount in item["Mounts"] if mount["Type"] != "tmpfs"]
        assert len(mounts) == 1, f"unexpected signer mounts: {service}"
        mount = mounts[0]
        assert mount["Destination"] == "/run/secrets" and not mount["RW"]
        secret_dirs[service] = mount["Source"].replace("\\", "/").rstrip("/")
        assert PurePosixPath(secret_dirs[service]).name == "ORG-" + service[7:].upper()
        assert item["HostConfig"]["ReadonlyRootfs"] and not item["HostConfig"]["Privileged"]
    assert len(set(secret_dirs.values())) == 7, "signers share secret directories"
    for service in ("api", "relayer"):
        item = services[service]
        assert not item["HostConfig"]["Privileged"]
        for mount in item["Mounts"]:
            source = mount["Source"].replace("\\", "/").rstrip("/")
            assert "docker.sock" not in source and mount["Destination"] != "/run/final-secrets"
            for directory in secret_dirs.values():
                if source == directory or directory.startswith(source + "/"):
                    raise AssertionError(f"signer secret tree exposed to {service}")
                if source.startswith(directory + "/"):
                    assert service == "api" and source == directory + "/signing-service-token"
                    assert mount["Destination"].startswith("/run/signer-tokens/") and not mount["RW"]
        docker("exec", item["Id"], "python", "-c",
               "from pathlib import Path; assert not Path('/run/final-secrets').exists(); "
               "assert not list(Path('/run').rglob('*.keystore.json')); "
               "assert not list(Path('/run').rglob('*.passphrase'))")
    for service, directory in secret_dirs.items():
        item = services[service]
        organization = PurePosixPath(directory).name
        probe = (
            "import json; from pathlib import Path; "
            "p=json.loads(Path('/run/secrets/policy.json').read_text()); "
            f"assert all(k['organization_id']=={organization!r} for k in p['keys']); "
            "assert all(Path('/run/secrets',k['keystore']).is_file() for k in p['keys']); "
            "assert all(Path('/run/secrets',k['passphrase_file']).is_file() for k in p['keys']); "
            "assert not Path('/run/final-secrets').exists(); "
            "assert not Path('/run/signer-tokens').exists()"
        )
        docker("exec", item["Id"], "python", "-c", probe)
        for other, other_directory in secret_dirs.items():
            if other == service:
                continue
            other_org = PurePosixPath(other_directory).name
            docker("exec", item["Id"], "python", "-c",
                   "from pathlib import Path; "
                   f"assert not Path('/run/secrets/{other_org}/business.keystore.json').exists(); "
                   f"assert not Path('/run/final-secrets/{other_org}/business.keystore.json').exists()")
    print(json.dumps({"keyIsolation": "PASS", "apiOrganizationPrivateKeyAccess": False,
                      "relayerOrganizationPrivateKeyAccess": False,
                      "crossSignerPrivateKeyAccess": False, "signersChecked": 7}))


if __name__ == "__main__":
    main()
