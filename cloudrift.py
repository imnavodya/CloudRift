#!/usr/bin/env python3
"""
CloudRift — AWS IAM Privilege Escalation Path Finder
Run this file to start the interactive terminal mode.
"""

import sys

if len(sys.argv) > 1:
    from cloudrift.cli import main
    main()
else:
    from cloudrift.interactive import run_interactive
    run_interactive()
