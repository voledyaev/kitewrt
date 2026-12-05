"""Preserve the deployed KiteWrt userspace across same-device sysupgrades."""

from __future__ import annotations

import asyncio
import fcntl
import gzip
import hashlib
import os
import platform
import re
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

APP = Path("usr/lib/kitewrt")
SERVICES = ("singbox", "kitewrt", "kitewrt-guard")
DEST = Path("/etc/kitewrt/restore")


def _add_tree(archive: tarfile.TarFile, source: Path, name: str) -> None:
    def keep(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        if Path(info.name).name in {"__pycache__", ".DS_Store"} or info.name.endswith(".pyc"):
            return None
        return info

    archive.add(source, arcname=name, filter=keep)


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def snapshot(root: Path, destination: Path, installer: Path) -> None:
    """Replace the manifest only after the new archive verifies on flash."""
    paths = [APP / "kitewrt", APP / "vendor", Path("usr/bin/sing-box")]
    paths.extend(Path("etc/init.d") / service for service in SERVICES)
    python = root / APP / "python"
    if python.is_symlink():
        target = os.readlink(python)
        if not re.fullmatch(r"python-[0-9.]+-[0-9]+", target):
            raise ValueError(f"unrecognised managed Python directory: {target}")
        paths.extend([APP / target, APP / "python"])
    for path in ["kitewrt/__main__.py", "vendor/fastapi/__init__.py"]:
        if not (root / APP / path).is_file():
            raise ValueError(f"incomplete installation: {path}")

    destination.mkdir(parents=True, exist_ok=True)
    pointer = destination / "current"
    with (destination / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # SIGKILL or power loss skips TemporaryDirectory's normal cleanup.
        # The exclusive lock also covers staging, so no other writer uses these.
        prefix = ".kitewrt-stage-"
        for abandoned in destination.glob(prefix + "*"):
            if not abandoned.is_symlink() and abandoned.is_dir():
                shutil.rmtree(abandoned)
        with tempfile.TemporaryDirectory(prefix=prefix, dir=destination) as tmp:
            stage = Path(tmp)
            candidate = stage / "kit.tgz"
            with tarfile.open(candidate, "w:gz", compresslevel=1) as archive:
                _add_tree(archive, installer, "installer")
                for path in paths:
                    _add_tree(archive, root / path, str(path))

            # Read through the gzip trailer before publishing; tar -t alone may
            # stop at the tar end marker before reaching a broken gzip trailer.
            with gzip.open(candidate) as reader:
                while reader.read(1024 * 1024):
                    pass
            digest = _digest(candidate)
            candidate.chmod(0o600)
            _sync(candidate)
            candidate.replace(destination / f"kit-{digest}.tgz")
            manifest = stage / "current"
            manifest.write_text(f"{digest} {platform.machine()}\n")
            _sync(manifest)
            _sync(destination)
            manifest.replace(pointer)
            _sync(destination)
        for previous in destination.glob("kit-*.tgz"):
            if previous.name != f"kit-{digest}.tgz" and re.fullmatch(
                r"kit-[a-f0-9]{64}\.tgz", previous.name
            ):
                previous.unlink()


async def finish_restore() -> None:
    # Called after shell extraction, using the restored interpreter and vendor
    # directory. Only firmware packages may need a download (kernel ABI).
    from installer import steps
    from installer.ssh import LocalRouter

    router = LocalRouter()
    await steps.preflight_openwrt(router)
    await steps.ensure_tools(router)
    await steps.ensure_iptables(router)
    await steps.ensure_tproxy(router)
    await steps.ensure_iproute2(router)
    await steps.ensure_ipset(router)
    # A standalone refresh can snapshot an older running version. Its saved
    # firewall policy must stay in effect; only the newer guard implements the
    # boot-policy command used by the installer migration.
    if (Path(steps.REMOTE_APP) / "kitewrt/egress_guard.py").is_file():
        await steps.ensure_nft_guard(router)
        await steps.setup_firewall(router)
    await steps.ensure_loader_shim(router, await steps.detect_arch(router))
    await router.run("/usr/bin/sing-box version", check=True)
    await router.run("mkdir -p /etc/sing-box", check=True)
    await steps.install_sysupgrade_keep(router)
    for service in SERVICES:
        await router.run(
            f"/etc/init.d/{service} disable && /etc/init.d/{service} enable", check=True
        )
    await steps.start_daemon(router)


if __name__ == "__main__":
    if sys.argv[1:] == ["pack"]:
        snapshot(Path("/"), DEST, Path(__file__).resolve().parent)
    elif sys.argv[1:] == ["finish"]:
        asyncio.run(finish_restore())
    else:
        sys.exit("expected pack or finish")
