"""Approved public teaching archives. Changes require conscious hash review.

These are synthetic public teaching fixtures, not the private study roadmap.
To publish a modified archive, first review its contents and update its digest.
"""
from pathlib import Path
from hashlib import sha256
PUBLIC_ARCHIVE_SHA256 = {
    'b013-lab.zip': 'c4fd474d24a64148cd9873cdcd397a7e07d7b193c037045b2d7a0d7e30ebc18f',
    'b1116-lab.zip': '141f5a21731458b9a62ab3a826a2c0dd795bfebffe133780969f19c2507e5e59',
    'b410-lab.zip': '9869216857304fc024b7c7ce9cab117047bd872f37dfcf81f7606da67aac2ae3',
    'finish-lab.zip': 'bf7c14091e87ceee8585cb600ec751ed15d1c89947875fdbb726789ac71314f9',
    'research-lab.zip': '63a262bc14d9ed80c9a8e45dba7db44a9d99000dfd5332516c288fa74a8f93ce',
    'study-print.zip': '70101755183be017d9cd02afe5a259f6d18bcec4492aa1def28d4faed35abd0a',
}

def verify_public_archive(path: Path):
    name = path.name
    expected = PUBLIC_ARCHIVE_SHA256.get(name)
    if not expected:
        raise ValueError(f"Unreviewed public archive: {name}")
    actual = sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError(f"Public archive changed; content review and hash approval required: {name}")
