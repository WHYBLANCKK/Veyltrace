"""Start the single-process desktop dashboard on loopback."""
import argparse
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn

from backend.api.app import create_app


def main():
    parser = argparse.ArgumentParser(description="Run Veyltrace locally")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--temporary", action="store_true",
                        help="Use a separate empty workspace removed on normal exit")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Expected a port from 1 to 65535")
    with ExitStack() as stack:
        folder = Path("var")
        if args.temporary:
            folder = Path(stack.enter_context(TemporaryDirectory(prefix="veyltrace-")))
            print("Temporary workspace. Cases are removed on normal exit.")
        app = create_app(folder / "veyltrace.sqlite3", temporary=args.temporary)
        uvicorn.run(app, host="127.0.0.1", port=args.port, proxy_headers=False,
                    access_log=False, ws="none", workers=1)


if __name__ == "__main__":
    main()
