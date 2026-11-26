"""revokecatalog - recoverable synthetic virtual permission catalog.

World model
-----------
* Objects are addressed by stable object IDs.
* Directory entries (links) are addressed by (parent object ID, name).
* One object may be linked under several parents (aliases / hard links).
* Every entry carries a monotonically increasing security *generation*.
* ACL grants ("approvals") are stable IDs; replacing an ACL supersedes the
  old grant IDs and revoking one permanently kills every handle that was
  opened through it.
"""

from .model import ROOT_ID, CatalogState, Handle, entry_key
from .engine import (
    CatalogError,
    apply_op,
    apply_transaction,
    check_access,
    open_handle,
    rebind_handle,
)
from .audit import proof_for_path, proof_for_object, reachable_ancestors
from .disk import Disk, CrashInjected
from .journal import (
    CRASH_POINTS,
    submit_transaction,
    recover,
    load_state,
    save_snapshot,
    open_disk,
)
from .search import schedule_dependence

__all__ = [
    "ROOT_ID",
    "CatalogState",
    "Handle",
    "entry_key",
    "CatalogError",
    "apply_op",
    "apply_transaction",
    "check_access",
    "open_handle",
    "rebind_handle",
    "proof_for_path",
    "proof_for_object",
    "reachable_ancestors",
    "Disk",
    "CrashInjected",
    "CRASH_POINTS",
    "submit_transaction",
    "recover",
    "load_state",
    "save_snapshot",
    "open_disk",
    "schedule_dependence",
]
