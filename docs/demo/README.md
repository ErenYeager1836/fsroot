# Demo

`docs/demo.gif` is a real run of `demo.sh`, rendered with `termgif.py` (needs Pillow):

```sh
mkdir -p /tmp/run/work /tmp/run/outside && cp race.py evil_tar.py /tmp/run/work/
python termgif.py demo.sh ../demo.gif --cwd /tmp/run/work --cols 110 --rows 24
```

* `race.py` races a `realpath()` + `startswith()` check against a process that
  keeps swapping a directory for a link to a directory outside the root, and
  then runs the same reads through `fsroot.Root`.
* `evil_tar.py` writes a tar whose first member is a link `assets -> ../outside`
  and whose second member is `assets/.bashrc`.
