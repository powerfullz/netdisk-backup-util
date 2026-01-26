"""Root launcher for netdisk-backup-util.

This shim forwards execution to src/main.py so users can run:
    python main.py <command>
"""

from __future__ import annotations

import os
import runpy
import sys


def _run() -> None:
	root_dir = os.path.dirname(os.path.abspath(__file__))
	src_dir = os.path.join(root_dir, "src")
	src_main = os.path.join(src_dir, "cli.py")
	if not os.path.isfile(src_main):
		raise SystemExit(f"未找到入口文件：{src_main}")
	if src_dir not in sys.path:
		sys.path.insert(0, src_dir)
	runpy.run_path(src_main, run_name="__main__")


if __name__ == "__main__":
	_run()
