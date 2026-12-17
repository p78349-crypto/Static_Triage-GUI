"""Lock and update the hash history without duplicate operation IDs."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Generator


@contextmanager
def history_lock(target: Path) -> Generator[None, None, None]:
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target.with_name(target.name + ".lock")
    is_junction = getattr(lock_path, "is_junction", None)
    if lock_path.is_symlink() or (is_junction and is_junction()):
        raise OSError(f"History lock must not be a link: {lock_path}")
    with lock_path.open("a+b") as lock:
        lock.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == "nt":
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def append_history(
    entry: dict[str, Any],
    target: Path,
    load: Callable[[Path], list[dict[str, Any]]],
    write: Callable[[Path, bytes], None],
    limit: int,
    cancel_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    target = target.resolve()
    with history_lock(target):
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("Hash history recording cancelled.")
        history = load(target)
        operation_id = entry.get("operation_id")
        if operation_id is not None:
            if not isinstance(operation_id, str) or not operation_id:
                raise ValueError("Invalid history operation_id.")
            for existing in history:
                if existing.get("operation_id") == operation_id:
                    old_entry = {
                        key: value
                        for key, value in existing.items()
                        if key != "recorded_at"
                    }
                    if old_entry != entry:
                        raise ValueError("Conflicting history operation_id.")
                    return history
        history.append({
            **entry,
            "recorded_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        })
        history = history[-limit:]
        payload = json.dumps(
            history,
            ensure_ascii=False,
            indent=2,
        ).encode("utf-8")
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("Hash history recording cancelled.")
        write(target, payload)
        confirmed = load(target)
        if confirmed != json.loads(payload):
            raise OSError("Hash history verification failed after writing.")
        return confirmed
