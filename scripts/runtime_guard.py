#!/usr/bin/env python3
"""CLI entry point for the AI Doctor runtime guard.

Usage:
    python3 scripts/runtime_guard.py --shell "ls -la"
    python3 scripts/runtime_guard.py --python agent_tool.py
    python3 scripts/runtime_guard.py --allow-host api.example.com -- curl https://api.example.com/health

Exit code 3 means the guard blocked the action before it took effect.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "src"))
import runtime_guard  # noqa: E402

if __name__ == "__main__":
    sys.exit(runtime_guard.main())
