import json
import os
import sys
import tempfile
import unittest

SCRIPTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import xref_query


class XrefQueryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out_dir = self.tmp.name
        with open(os.path.join(self.out_dir, "xref_strings.json"), "w", encoding="utf-8") as f:
            json.dump({
                "service/finds/playlist": {
                    "total": 1,
                    "refs": [
                        {
                            "func": "Page::doRequest",
                            "addr": "0xd3e76c",
                            "file": "asm/page.dart",
                            "insn": "0xd3e880",
                        }
                    ],
                },
                "other": {"total": 1, "refs": []},
            }, f)
        self.calls = {
            "0x100": {
                "name": "Crypto::encvMobile",
                "file": "asm/crypto.dart",
                "callers": [
                    {"addr": "0x200", "name": "Api::<anonymous closure>", "insn": "0x210", "kind": "call"},
                ],
                "callees": [],
            },
            "0x200": {
                "name": "Api::<anonymous closure>",
                "file": "asm/api.dart",
                "callers": [
                    {"addr": "0x300", "name": "Api::delPlaylist", "insn": "0x310", "kind": "closure"},
                    {"addr": "0x100", "name": "Crypto::encvMobile", "insn": "0x120", "kind": "call"},
                ],
                "callees": [
                    {"addr": "0x100", "name": "Crypto::encvMobile", "insn": "0x210", "kind": "call"},
                ],
            },
            "0x300": {
                "name": "Api::delPlaylist",
                "file": "asm/api.dart",
                "callers": [],
                "callees": [
                    {"addr": "0x200", "name": "Api::<anonymous closure>", "insn": "0x310", "kind": "closure"},
                ],
            },
        }
        with open(os.path.join(self.out_dir, "xref_calls.json"), "w", encoding="utf-8") as f:
            json.dump(self.calls, f)

    def tearDown(self):
        self.tmp.cleanup()

    def test_string_query_case_insensitive_and_exact(self):
        hits = xref_query.query_strings(self.out_dir, "PLAYLIST", exact=False, limit=10)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], "service/finds/playlist")
        self.assertEqual(xref_query.query_strings(self.out_dir, "PLAYLIST", exact=True, limit=10), [])

    def test_trace_callers_follows_closure_and_avoids_cycles(self):
        lines = xref_query.trace_callers(self.calls, "0x100", max_depth=3)
        joined = "\n".join(lines)
        self.assertIn("Crypto::encvMobile @ 0x100", joined)
        self.assertIn("<- [call] Api::<anonymous closure> @ 0x200", joined)
        self.assertIn("<- [closure] Api::delPlaylist @ 0x300", joined)

    def test_main_accepts_explicit_out_dir(self):
        rc = xref_query.main([self.out_dir, "--str", "playlist"])
        self.assertEqual(rc, 0)

    def test_frida_hook_generation(self):
        snippet = xref_query.format_frida_hook("0x100", "Crypto::encvMobile", "asm/crypto.dart", arg_count=2)
        self.assertIn("Interceptor.attach(libapp.add(0x100)", snippet)
        self.assertIn("Crypto::encvMobile @ 0x100 (asm/crypto.dart)", snippet)
        self.assertIn("for (let i = 0; i < 2; i++)", snippet)
        rc = xref_query.main([self.out_dir, "--frida", "encvMobile"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
