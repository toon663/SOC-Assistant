"""Dependency-free frontend tests; no browser/provider/backend writes."""
from pathlib import Path
import shutil
import subprocess
import unittest


class PrognosticFrontendTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js is not installed; standalone frontend tests require Node.js")
    def test_node_frontend_suite(self):
        suite=Path(__file__).parent/"frontend/prognostic.test.cjs"
        result=subprocess.run([shutil.which("node"),"--test",str(suite)],capture_output=True,text=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
