"""scripts/check_risk_texts.py: every risk, warning and block code of the backend has its sentence in the section the dialog looks in, in both languages.
Run: cd updater && python3 -m unittest test_check_risk_texts"""
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("check_risk_texts", ROOT / "scripts" / "check_risk_texts.py")
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

SERVICE = '''
from app.services.network_kinds_core import risk as _risk

def assess(risks, warnings, blocks, row, flag):
    risks.append(_risk("code_risk", n=1))
    warnings.append(_risk("code_warning"))
    blocks.append(_risk("code_block"))
    row["blocks"].append(_risk("code_row_block"))
    code = "code_var_a" if flag else "code_var_b"
    risks.append(_risk(code))
    return [_risk("code_anywhere")]

def _add_block(row, code, **params):
    row["blocks"].append(_risk(code, **params))

def other(row):
    _add_block(row, "code_helper_block")
'''


def texts(extra=None, skip=()):
    sections = {"risks": ["code_risk", "code_var_a", "code_var_b"], "warnings": ["code_warning"],
                "blocks": ["code_block", "code_row_block", "code_helper_block", "code_anywhere"]}
    network = {s: {c: f"text {c}" for c in codes if c not in skip} for s, codes in sections.items()}
    for section, code in (extra or []):
        network[section][code] = "text"
    return {"network": network}


class CheckRiskTexts(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / "backend/app/services").mkdir(parents=True)
        (self.root / "frontend/lib/i18n").mkdir(parents=True)
        (self.root / "backend/app/services/kinds.py").write_text(SERVICE, encoding="utf-8")

    def write(self, de, en=None):
        for lang, catalog in (("de", de), ("en", en if en is not None else de)):
            (self.root / f"frontend/lib/i18n/{lang}.json").write_text(json.dumps(catalog), encoding="utf-8")

    def test_collects_every_form_of_call(self):
        codes, problems = CHECK.collect(self.root / "backend/app")
        self.assertEqual(problems, [])
        self.assertEqual(set(codes), {"code_risk", "code_warning", "code_block", "code_row_block", "code_var_a", "code_var_b", "code_anywhere", "code_helper_block"})
        self.assertEqual({s for s, _ in codes["code_risk"]}, {"risks"})
        self.assertEqual({s for s, _ in codes["code_warning"]}, {"warnings"})
        self.assertEqual({s for s, _ in codes["code_row_block"]}, {"blocks"})
        self.assertEqual({s for s, _ in codes["code_helper_block"]}, {"blocks"})
        self.assertEqual({s for s, _ in codes["code_var_b"]}, {"risks"})
        self.assertEqual({s for s, _ in codes["code_anywhere"]}, {"any"})

    def test_complete_catalogs_pass(self):
        self.write(texts())
        problems, count = CHECK.check(self.root)
        self.assertEqual((problems, count), ([], 8))

    def test_missing_text_in_one_language_is_found(self):
        self.write(texts(), texts(skip=("code_warning",)))
        problems, _ = CHECK.check(self.root)
        self.assertEqual(len(problems), 1)
        self.assertIn("network.warnings.code_warning missing in en.json", problems[0])

    def test_text_in_the_wrong_section_is_found_and_says_where_it_is(self):
        catalog = texts(skip=("code_risk",))
        catalog["network"]["warnings"]["code_risk"] = "in the wrong place"
        self.write(catalog)
        problems, _ = CHECK.check(self.root)
        self.assertEqual(len(problems), 2)      # de and en
        self.assertIn("network.risks.code_risk missing in de.json (the text is under network.warnings.code_risk", problems[0])

    def test_a_code_in_a_variable_is_checked_for_every_value(self):
        self.write(texts(skip=("code_var_b",)))
        problems, _ = CHECK.check(self.root)
        self.assertEqual(len(problems), 2)
        self.assertTrue(all("code_var_b" in p for p in problems))

    def test_a_conditional_text_in_the_call_is_checked_for_both_branches(self):
        (self.root / "backend/app/services/cond.py").write_text(
            'from x import risk\ndef f(blocks, flag):\n    blocks.append(risk("code_cond_a" if flag else "code_cond_b"))\n', encoding="utf-8")
        codes, problems = CHECK.collect(self.root / "backend/app")
        self.assertEqual(problems, [])
        self.assertIn("code_cond_a", codes)
        self.assertIn("code_cond_b", codes)
        self.assertEqual({s for s, _ in codes["code_cond_b"]}, {"blocks"})

    def test_unresolvable_code_is_a_problem_not_a_pass(self):
        (self.root / "backend/app/services/more.py").write_text("from x import risk\ndef f(risks, mystery):\n    risks.append(risk(mystery.code))\n", encoding="utf-8")
        _, problems = CHECK.collect(self.root / "backend/app")
        self.assertEqual(len(problems), 1)

    def test_repository_is_complete(self):
        problems, count = CHECK.check(ROOT)
        self.assertEqual(problems, [])
        self.assertGreater(count, 150)


if __name__ == "__main__":
    unittest.main()
