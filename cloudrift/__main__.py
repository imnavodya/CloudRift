"""Allow running with: python -m cloudrift"""

import sys

if len(sys.argv) > 1:
    from cloudrift.cli import main
else:
    from cloudrift.interactive import run_interactive as main

main()
