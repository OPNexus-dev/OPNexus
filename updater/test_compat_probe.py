"""scripts/compat_probe.py: the body of an answer (live 1.44 LE-3: the four CSV export GETs answer 200 text/csv and were reported as failures).
Run: cd updater && python3 -m unittest test_compat_probe"""
import importlib.util
import unittest
from pathlib import Path

_spec = importlib.util.spec_from_file_location("compat_probe", Path(__file__).resolve().parent.parent / "scripts" / "compat_probe.py")
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)


class DecodeBody(unittest.TestCase):
    def test_json_is_parsed_and_anything_else_is_text_not_an_error(self):
        self.assertEqual(probe.decode_body(b'{"a": 1}'), {"a": 1})
        self.assertEqual(probe.decode_body(b"name,address\nhost-a,192.0.2.10\n"), "name,address\nhost-a,192.0.2.10\n")
        self.assertEqual(probe.decode_body(b""), "")
        self.assertEqual(probe.decode_body(b"x" * 1000), "x" * 300)          # cut
        self.assertEqual(probe.decode_body("\xe4".encode("latin-1")), "�")      # not UTF-8: replaced, never raised


if __name__ == "__main__":
    unittest.main()
