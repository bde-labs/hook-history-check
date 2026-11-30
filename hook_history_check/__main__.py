import sys
from .cli import main

sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr, sys.stdin.buffer))
