"""The mutation tool must not call a mutation killed when no test ran (S-13, 1.44 Phase 2): pytest answers exit code 5 when a selection
collects nothing, and the old tool counted every non-zero code as killed."""
import json

import pytest

from tests import mutation_check as mc


@pytest.mark.parametrize("code, verdict", [(0, mc.SURVIVED), (1, mc.KILLED), (2, mc.KILLED), (3, mc.ERROR), (4, mc.ERROR), (5, mc.ERROR), (137, mc.ERROR)])
def test_exit_codes_are_judged_as_documented(code, verdict):
    assert mc.classify(code) == verdict


def test_exit_code_5_counts_as_survived():
    """The case that was wrong: nothing collected is no kill."""
    assert mc.classify(5) != mc.KILLED


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / "mod.py").write_text("def double(x):\n    return x * 2\n\n\ndef unused():\n    return 'u'\n")
    (tmp_path / "test_mod.py").write_text("from mod import double\n\n\ndef test_double():\n    assert double(2) == 4\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    return tmp_path


def _mutation(**kw):
    return {"file": "mod.py", "old": "return x * 2", "new": "return x * 3", "tests": "test_mod.py", **kw}


def test_a_failing_test_kills_the_mutation_and_the_file_is_restored(project):
    original = (project / "mod.py").read_text()
    assert mc.run_mutation(_mutation())[0] == mc.KILLED
    assert (project / "mod.py").read_text() == original


def test_passing_tests_let_the_mutation_survive(project):
    assert mc.run_mutation(_mutation(old="return 'u'", new="return 'v'"))[0] == mc.SURVIVED


def test_a_selection_that_collects_nothing_is_an_error_not_a_kill(project):
    verdict, detail = mc.run_mutation(_mutation(tests="test_mod.py -k no_such_test"))
    assert verdict == mc.ERROR and "no tests collected" in detail


def test_a_wrong_path_in_the_selection_is_an_error_not_a_kill(project):
    assert mc.run_mutation(_mutation(tests="test_missing.py"))[0] == mc.ERROR


def test_a_missing_or_ambiguous_anchor_is_an_error(project):
    assert mc.run_mutation(_mutation(old="no such text"))[0] == mc.ERROR
    assert mc.run_mutation(_mutation(old="return"))[0] == mc.ERROR


def test_a_mutation_that_breaks_the_import_is_killed(project):
    assert mc.run_mutation(_mutation(new="return x *"))[0] == mc.KILLED


def test_a_mutation_that_breaks_a_module_the_conftest_imports_is_killed(project):
    (project / "conftest.py").write_text("import mod  # noqa: F401\n")
    assert mc.run_mutation(_mutation(new="return x *"))[0] == mc.KILLED


def test_main_fails_a_file_with_a_dead_selection_and_names_it(project, capsys):
    spec = project / "spec.json"
    spec.write_text(json.dumps([_mutation(name="live"), _mutation(name="dead", tests="test_mod.py -k no_such_test")]))
    assert mc.main(str(spec)) == 1
    out = capsys.readouterr().out
    assert "KILLED   live" in out and "ERROR    dead" in out and "1/2 mutations killed" in out


def test_main_passes_when_every_mutation_is_killed(project, capsys):
    spec = project / "spec.json"
    spec.write_text(json.dumps([_mutation(name="live")]))
    assert mc.main(str(spec)) == 0
    assert "1/1 mutations killed" in capsys.readouterr().out
