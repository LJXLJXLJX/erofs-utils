"""Check extraction of Linux file capabilities with ownership and hard links."""

import argparse
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mkfs", type=Path)
    parser.add_argument("fsck", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run as root with CAP_CHOWN and CAP_SETFCAP")

    # Linux VFS_CAP_REVISION_2, effective, with CAP_NET_RAW permitted.
    capability = struct.pack("<IIIII", 0x02000001, 1 << 13, 0, 0, 0)
    xattr = "security.capability"
    owner = (12345, 12346)
    with tempfile.TemporaryDirectory(prefix="erofs-file-capabilities-") as directory:
        work = Path(directory)
        source = work / "source"
        source.mkdir()
        original = source / "file"
        original.write_bytes(b"capability metadata fixture\n")
        os.chown(original, *owner)
        original.chmod(0o751)
        os.setxattr(original, xattr, capability)
        os.link(original, source / "hardlink")

        image = work / "image"
        extracted = work / "extracted"
        subprocess.run([args.mkfs.resolve(), image, source], check=True)
        subprocess.run([
            args.fsck.resolve(), "--xattrs", "--preserve",
            f"--extract={extracted}", image,
        ], check=True)

        first = (extracted / "file").stat()
        for name in ("file", "hardlink"):
            path = extracted / name
            details = path.stat()
            if (details.st_uid, details.st_gid) != owner:
                raise RuntimeError(f"wrong ownership for {name}")
            if stat.S_IMODE(details.st_mode) != 0o751:
                raise RuntimeError(f"wrong permissions for {name}")
            if details.st_ino != first.st_ino:
                raise RuntimeError(f"hard link was lost for {name}")
            if os.getxattr(path, xattr) != capability:
                raise RuntimeError(f"wrong file capability for {name}")
            if path.read_bytes() != original.read_bytes():
                raise RuntimeError(f"wrong contents for {name}")
    print("PASS: file capability, ownership, permissions, and hard link")


if __name__ == "__main__":
    main()
