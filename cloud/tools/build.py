"""Cross-build the room server and OpenWrt collector packages."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
DIST = ROOT / "dist"


def run(goos: str, goarch: str, output: Path, package: str, goarm: str = "") -> None:
    environment = os.environ.copy()
    environment.update(GOOS=goos, GOARCH=goarch, CGO_ENABLED="0")
    if goarm:
        environment["GOARM"] = goarm
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-ldflags=-s -w", "-o", str(output), package],
                   cwd=ROOT, env=environment, check=True)


def package_router(profile: str, binary: Path) -> Path:
    target = DIST / f"collector-{profile}.tar.gz"
    with tempfile.TemporaryDirectory(prefix="arena-router-") as temporary:
        stage = Path(temporary)
        shutil.copy2(binary, stage / "collector")
        for name in ("arena-radar-router.init", "arena-radar-router-menu.json", "arena-radar-router.htm"):
            data = (ROOT / "deploy" / name).read_bytes()
            (stage / name).write_bytes(data.replace(b"\r\n", b"\n").replace(b"\r", b""))
        with tarfile.open(target, "w:gz") as archive:
            for name in ("collector", "arena-radar-router.init", "arena-radar-router-menu.json", "arena-radar-router.htm"):
                archive.add(stage / name, arcname=name)
    return target


def main() -> int:
    manifest = json.loads((DIST / "manifest.json").read_text(encoding="utf-8"))
    BIN.mkdir(exist_ok=True)
    DIST.mkdir(exist_ok=True)
    run("linux", "amd64", BIN / "arena-server-linux-amd64", "./cmd/radar-server")
    run("linux", "arm64", BIN / "arena-server-linux-arm64", "./cmd/radar-server")
    run("windows", "amd64", BIN / "arena-server.exe", "./cmd/radar-server")
    targets = {
        "amd64": ("amd64", ""),
        "arm64": ("arm64", ""),
        "armv7": ("arm", "7"),
        "mipsle": ("mipsle", ""),
    }
    binaries = {}
    for label, (arch, arm) in targets.items():
        output = BIN / f"collector-linux-{label}"
        run("linux", arch, output, "./cmd/collector", arm)
        binaries[label] = output
    archives = []
    for profile, target in manifest["router_profiles"].items():
        archives.append(package_router(profile, binaries[target]))
    hashes = []
    for path in sorted(archives):
        hashes.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
    (DIST / "checksums.sha256").write_bytes(("\n".join(hashes) + "\n").encode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
