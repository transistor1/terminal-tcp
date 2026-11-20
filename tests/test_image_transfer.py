"""Read-only native MCP image transfer tests."""
import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

from terminal_mcp import ToolRejectedError, read_image_file

PNG = bytes.fromhex("89504e470d0a1a0a") + b"image-test-payload"


class ImageTransferTests(unittest.TestCase):
    def test_exact_bytes_and_mime(self):
        with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
            path = Path(directory) / "graph.png"
            path.write_bytes(PNG)
            result = read_image_file(str(path))
            self.assertEqual(result.type, "image")
            self.assertEqual(result.mime_type, "image/png")
            self.assertEqual(hashlib.sha256(base64.b64decode(result.data)).digest(),
                             hashlib.sha256(PNG).digest())

    def test_rejects_unsupported_extension_and_invalid_signature(self):
        with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
            path = Path(directory) / "graph.txt"
            path.write_bytes(PNG)
            with self.assertRaises(ToolRejectedError):
                read_image_file(str(path))
            path = Path(directory) / "graph.png"
            path.write_bytes(b"not a PNG")
            with self.assertRaises(ToolRejectedError):
                read_image_file(str(path))

    def test_rejects_missing_and_outside_home(self):
        with self.assertRaises(FileNotFoundError):
            read_image_file(str(Path.home() / "nonexistent-graph-29388.png"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "graph.png"
            path.write_bytes(PNG)
            with self.assertRaises(ToolRejectedError):
                read_image_file(str(path))


if __name__ == "__main__":
    unittest.main()
