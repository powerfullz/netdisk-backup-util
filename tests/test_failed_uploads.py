import os
import tempfile
import unittest

from utils import (
    iter_failed_upload_items,
    load_failed_uploads,
    record_failed_upload,
    remove_failed_upload,
)


class FailedUploadsTests(unittest.TestCase):
    def test_record_iter_remove(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "failed_uploads.json")

            record_failed_upload(
                log_path,
                local_path="C:/data/a.txt",
                remote_path="/apps/app/a.txt",
                rel_path="a.txt",
                encrypt=False,
                mtime_ns=123,
                size=10,
                error="first",
            )

            data = load_failed_uploads(log_path)
            self.assertIn("items", data)
            self.assertEqual(len(data["items"]), 1)

            items = iter_failed_upload_items(log_path)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["attempts"], 1)
            self.assertEqual(items[0]["last_error"], "first")

            record_failed_upload(
                log_path,
                local_path="C:/data/a.txt",
                remote_path="/apps/app/a.txt",
                rel_path="a.txt",
                encrypt=False,
                mtime_ns=123,
                size=10,
                error="second",
            )

            items = iter_failed_upload_items(log_path)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["attempts"], 2)
            self.assertEqual(items[0]["last_error"], "second")

            removed = remove_failed_upload(log_path, "C:/data/a.txt", "/apps/app/a.txt")
            self.assertTrue(removed)
            self.assertEqual(len(iter_failed_upload_items(log_path)), 0)


if __name__ == "__main__":
    unittest.main()
