# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Start the artifact labs' shared origin against stand-in MinIO and server binaries."""

from argparse import Namespace
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
import unittest


LAB = Path(__file__).resolve().with_name("artifact-gateway-lab.py")
write_executable = runpy.run_path(str(LAB.with_name("executable-test-support.py")))["write_executable"]
FAKE_MINIO = '''
import json, os, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_PUT = answer

    def log_message(self, *args):
        pass

with open(os.environ["HOME"] + "/minio-environment.json", "w") as record:
    json.dump({name: value for name, value in os.environ.items() if name.startswith("MINIO_")}, record)
host, port = sys.argv[sys.argv.index("--address") + 1].rsplit(":", 1)
ThreadingHTTPServer((host, int(port)), Handler).serve_forever()
'''
# Like the binary, the stand-in validates the write setting first. It then starts only
# when storage writes are allowed, because the labs publish through this origin.
FAKE_SERVER = '''
import json, os, sys, time
setting = os.environ.get("GRANARY_ALLOW_UNAUTHENTICATED_WRITES", "false")
if setting not in ("true", "false"):
    sys.exit("startup failed: GRANARY_ALLOW_UNAUTHENTICATED_WRITES: expected `true` or `false`")
with open(os.environ["HOME"] + "/server-environment.json", "w") as record:
    json.dump({name: value for name, value in os.environ.items() if name.startswith("GRANARY_")}, record)
if setting != "true":
    sys.exit("fake granary-server: standalone read-only policy refuses storage writes")
print(json.dumps({"addr": "127.0.0.1:40443"}, separators=(",", ":")), flush=True)
while True:
    time.sleep(1)
'''


class SharedOrigin(unittest.TestCase):
    def setUp(self):
        self.lab = runpy.run_path(str(LAB))
        self.work = Path(self.enterContext(TemporaryDirectory()))
        self.private = self.work / "private"
        self.private.mkdir()
        self.args = Namespace(results=self.work / "results",
                              minio=self.executable("minio", FAKE_MINIO),
                              granary_server=self.executable("granary-server", FAKE_SERVER))
        self.args.results.mkdir()

    def executable(self, name, source):
        """Write SOURCE under the work directory as NAME, mode 0755, with an isolated Python shebang."""
        path = self.work / name
        write_executable(path, f"#!{sys.executable} -I\n{source}", 0o755)
        return path

    def test_origin_allows_the_labs_legacy_publishes(self):
        cert, key = self.work / "cert.pem", self.work / "key.pem"
        with self.lab["origin"](self.args, self.work, self.private, cert, key, "sha256/pin") as conn:
            self.assertEqual(conn, ["--endpoint", "https://127.0.0.1:40443", "--pin", "sha256/pin"])
        environment = json.loads((self.private / "server-environment.json").read_text())
        self.assertEqual(environment["GRANARY_ALLOW_UNAUTHENTICATED_WRITES"], "true")
        self.assertEqual(environment["GRANARY_LISTEN"], "127.0.0.1:0")
        self.assertNotIn("MINIO_EXTRA", self.minio_environment())
        # The opt-in is for a server without an authority; with one it refuses to start.
        self.assertFalse([name for name in environment if name.startswith("GRANARY_AUTHORITY_")])

    def minio_environment(self):
        return json.loads((self.private / "minio-environment.json").read_text())

    def test_object_store_passes_more_settings_to_minio(self):
        with self.lab["object_store"](self.args, self.work, self.private, {"MINIO_EXTRA": "on"}) as store:
            started = self.minio_environment()
        self.assertEqual(started["MINIO_EXTRA"], "on")
        self.assertEqual(started["MINIO_ROOT_PASSWORD"], store["AWS_SECRET_ACCESS_KEY"])
        self.assertNotIn("GRANARY_ALLOW_UNAUTHENTICATED_WRITES", store)


if __name__ == "__main__":
    unittest.main()
