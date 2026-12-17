"""Offline retention checks with no remote or identity access."""
import runpy
from pathlib import Path

root = Path(__file__).resolve().parent
backup = runpy.run_path(str(root / "anb-backup-sets.py"))
restore = runpy.run_path(str(root / "anb_restore.py"))
names = [
    f"anb-401-full-rev{day+3}-202601{day:02d}T000000Z-abcdefgh-{'0'*64}.tar.age"
    for day in range(1, 14)
]
for pattern in [backup["REMOTE"], restore["SET"]]:
    assert all(pattern.fullmatch(name) for name in names)
    assert not pattern.fullmatch(names[0].replace("rev4", "rev0"))
    assert not pattern.fullmatch("../" + names[0])
assert backup["expired"](names, names[-1]) == names[2::-1]
assert backup["expired"](names[:10], names[9]) == []
assert names[0] not in backup["expired"](names, names[0])
print("PASS: cross-revision retention and archive names")
