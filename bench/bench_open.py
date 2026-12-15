"""Cost of a confined open+read+close against the built-in open().

usage: python bench/bench_open.py [depth] [n]
"""

from __future__ import annotations

import os
import sys
import tempfile
import time

import fsroot


def timeit(fn, n: int) -> float:  # type: ignore[no-untyped-def]
    for _ in range(min(n, 1000)):
        fn()
    t = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t) / n * 1e6


def main() -> None:
    depth = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 20000
    base = tempfile.mkdtemp()
    rel = "/".join(f"d{i}" for i in range(depth)) + "/file.txt"
    os.makedirs(os.path.dirname(os.path.join(base, rel)))
    with open(os.path.join(base, rel), "w") as f:
        f.write("x" * 100)
    full = os.path.join(base, rel)

    def builtin() -> None:
        with open(full, "rb") as f:
            f.read()

    rows = [("built-in open() (no confinement)", timeit(builtin, n))]
    backends = ["walk"]
    if fsroot.Root(base).backend == "openat2":
        backends.insert(0, "openat2")
    for b in backends:
        root = fsroot.Root(base, backend=b)  # type: ignore[arg-type]
        rows.append((f"fsroot {b}", timeit(lambda r=root: r.read_bytes(rel), n)))
    print(f"open+read+close of a 100-byte file, {depth} directories deep, {n} runs")
    for name, us in rows:
        print(f"  {name:<34} {us:7.2f} us   x{us / rows[0][1]:.2f}")


if __name__ == "__main__":
    main()
