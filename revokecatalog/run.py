"""Top-level runner so the CLI works under ``python -I run.py ...``.

``-I`` (isolated mode) drops the script directory's implicit sys.path entry
for imports, so we add the project root explicitly before importing the
package.  No third-party modules are used.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from revokecatalog.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
