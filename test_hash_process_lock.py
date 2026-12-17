import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from local_triage import load_hash_check_history


class HashProcessLockTests(unittest.TestCase):
    def test_separate_process_history_writers_are_serialized(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.json"
            code = (
                "import sys; from pathlib import Path; "
                "from local_triage import record_hash_check; "
                "p=Path(sys.argv[1]); "
                "record_hash_check({'operation':'compare',"
                "'operation_id':sys.argv[2]}, p)"
            )
            processes = [
                subprocess.Popen(
                    [sys.executable, "-c", code, str(path), str(index)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                for index in range(3)
            ]
            for process in processes:
                stdout, stderr = process.communicate(timeout=30)
                self.assertEqual(process.returncode, 0, (stdout, stderr))
            ids = {
                item["operation_id"] for item in load_hash_check_history(path)
            }
            self.assertEqual(ids, {"0", "1", "2"})


if __name__ == "__main__":
    unittest.main()
