fsroot info
# 1. Check-then-open loses a symlink race; fsroot does not. Another process swaps user/ -> ../outside
python race.py 1.5
# 2. A tar that plants a link to ../outside and then writes assets/.bashrc "inside" it
python evil_tar.py
fsroot extract evil.tar site
fsroot extract evil.tar site --symlinks any
ls ../outside
