"""Exercise the firmware-only paths with Python 3.9 and no site packages."""

import io
import sys
import tarfile
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from installer import __main__ as cli
from installer.resources.extract_python import extract


def main() -> None:
    if sys.version_info[:2] != (3, 9) or not sys.flags.no_site:
        raise SystemExit(
            "Run with uv run --no-project --python 3.9 python -S scripts/check_bootstrap.py"
        )
    # Exercise the same CLI as restore.sh, without invoking any router commands.
    with (
        patch.object(sys, "argv", ["installer", "--local"]),
        patch.object(cli.flows, "do_install_local", new_callable=AsyncMock) as install,
    ):
        cli.main()
        install.assert_awaited_once_with(artifacts_dir=None)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        archive = root / "runtime.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            binary = tarfile.TarInfo("python/bin/python3.15")
            binary.size = 2
            tar.addfile(binary, io.BytesIO(b"ok"))
            link = tarfile.TarInfo("python/bin/python3")
            link.type = tarfile.SYMTYPE
            link.linkname = "python3.15"
            tar.addfile(link)
        extract(str(archive), str(root / "stage"))
        if (root / "stage/python/bin/python3").read_bytes() != b"ok":
            raise RuntimeError("Failed to unpack the managed interpreter")


if __name__ == "__main__":
    main()
