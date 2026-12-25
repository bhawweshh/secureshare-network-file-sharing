"""SecureShare graphical client entry point."""

from __future__ import annotations

import argparse
import sys
import tkinter as tk
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from common.config import ConfigError, load_client_config  # noqa: E402
from client.gui import SecureShareGUI  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Launch the SecureShare Tkinter client.")
    parser.add_argument(
        "--config",
        default=str(PROJECT_ROOT / "config" / "client_config.json"),
        help="Path to client_config.json",
    )
    parser.add_argument("--title", default=None, help="Optional custom window title")
    args = parser.parse_args(argv)

    try:
        config = load_client_config(args.config)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    root = tk.Tk()
    SecureShareGUI(root, config, window_title=args.title)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
