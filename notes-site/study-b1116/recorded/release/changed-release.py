"""CC0 original finite release fixture: one public input, no external effects."""
import sys
if sys.argv[1:]==['TEACH-42']:
    print('MARKER 42')
else:
    print('INPUT REJECTED')
    raise SystemExit(2)

# changed fixture
