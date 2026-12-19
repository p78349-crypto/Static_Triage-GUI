"""Locked File Manager package."""

from locked_file_manager.actions import (
    delete_file_safely,
    quarantine_file,
    schedule_delete_on_reboot,
)
from locked_file_manager.ai_advisor import (
    build_locked_file_llm_payload,
    query_locked_file_ai_summary,
)
from locked_file_manager.diagnose import (
    diagnose_locked_file,
    query_locking_processes,
)
from locked_file_manager.history import (
    load_locked_file_history,
    record_locked_file_action,
)
from locked_file_manager.persistence import (
    detect_cloud_sync_path,
    trace_persistence_references,
)
from locked_file_manager.resurrection_watch import (
    check_resurrections,
    find_duplicate_hashes,
    load_watch_list,
    register_watch_target,
    remove_watch_target,
)
from locked_file_manager.safety import (
    compute_sha256_safe,
    is_protected_system_path,
)
from locked_file_manager.bg_watcher import ResurrectionBgWatcher
from locked_file_manager.extras import (
    build_incident_report_json,
    build_incident_report_text,
    build_virustotal_url,
    export_incident_report,
    open_virustotal_hash,
)
from locked_file_manager.vault_expiry import (
    find_expired_vault_items,
    purge_expired_vault_items,
)
from locked_file_manager.vault import (
    list_vault_items,
    purge_from_vault,
    restore_from_vault,
)

__all__ = [
    "ResurrectionBgWatcher",
    "build_incident_report_json",
    "build_incident_report_text",
    "build_locked_file_llm_payload",
    "build_virustotal_url",
    "check_resurrections",
    "compute_sha256_safe",
    "delete_file_safely",
    "detect_cloud_sync_path",
    "diagnose_locked_file",
    "export_incident_report",
    "find_duplicate_hashes",
    "find_expired_vault_items",
    "is_protected_system_path",
    "load_locked_file_history",
    "load_watch_list",
    "list_vault_items",
    "open_virustotal_hash",
    "purge_expired_vault_items",
    "purge_from_vault",
    "quarantine_file",
    "query_locked_file_ai_summary",
    "query_locking_processes",
    "record_locked_file_action",
    "register_watch_target",
    "remove_watch_target",
    "restore_from_vault",
    "schedule_delete_on_reboot",
    "trace_persistence_references",
]
