from pathlib import Path


def parse_env(path):
    values = {}
    for no, raw in enumerate(Path(path).read_text().splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith('#'): continue
        if '=' not in s: raise SystemExit(f'Invalid env line {no}')
        k, v = s.split('=', 1); k=k.strip(); v=v.strip().strip('"').strip("'")
        if k in values: raise SystemExit(f'Duplicate config key: {k}')
        values[k]=v
    return values
