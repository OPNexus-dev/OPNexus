"""scripts/check_dashboard_cards.py: the dashboard catalog is the same in the frontend and the backend, and every entry has its texts.
Run: cd updater && python3 -m unittest test_check_dashboard_cards"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_dashboard_cards.py"
FILES = [
    "frontend/lib/dashboardCards.ts", "frontend/components/dashboard/cardViews.tsx", "frontend/lib/i18n/en.json", "frontend/lib/i18n/de.json",
    "backend/app/services/dashboard_layout_service.py", "backend/app/permissions.py",
]


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        for rel in FILES:
            (self.tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, self.tmp / rel)

    def run_check(self):
        return subprocess.run([sys.executable, str(SCRIPT), str(self.tmp)], capture_output=True, text=True)

    def edit(self, rel, old, new):
        path = self.tmp / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def test_the_repository_is_consistent(self):
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("consistent", result.stdout)

    def test_a_card_only_in_the_frontend_is_found(self):
        self.edit("backend/app/services/dashboard_layout_service.py", '"activity", "approvals", "baseline_drift", "reports_due")', '"activity", "approvals", "baseline_drift")')
        result = self.run_check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("card keys differ", result.stdout)

    def test_a_prepared_card_the_backend_already_accepts_is_found(self):
        self.edit("frontend/lib/dashboardCards.ts", 'permissions: ["backups.read"], ready: true }', 'permissions: ["backups.read"], ready: false }')
        result = self.run_check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("baseline_drift", result.stdout)

    def test_a_changed_factory_layout_is_found_in_either_file(self):
        self.edit("backend/app/services/dashboard_layout_service.py", '"cards": ["fleet", "gateways", "posture", "pending", "warnings", "activity"],', '"cards": ["fleet", "gateways", "pending", "warnings", "activity"],')
        result = self.run_check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("FACTORY_LAYOUT_V1 differs", result.stdout)

    def test_a_new_card_in_the_factory_layout_is_found(self):
        self.edit("backend/app/services/dashboard_layout_service.py", '"cards": ["fleet", "gateways", "posture", "pending", "warnings", "activity"],', '"cards": ["fleet", "gateways", "posture", "pending", "warnings", "activity", "approvals"],')
        self.edit("frontend/lib/dashboardCards.ts", 'Object.freeze(["fleet", "gateways", "posture", "pending", "warnings", "activity"])', 'Object.freeze(["fleet", "gateways", "posture", "pending", "warnings", "activity", "approvals"])')
        result = self.run_check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("came after the first dashboard", result.stdout)

    def test_a_missing_title_and_an_unknown_right_are_found(self):
        self.edit("frontend/lib/i18n/de.json", '"baseline_drift": "Abweichungen von der Basislinie",', "")
        self.edit("frontend/lib/dashboardCards.ts", 'permissions: ["approvals.read"], ready: true },\n  // `baseline_drift`', 'permissions: ["approvals.reed"], ready: true },\n  // `baseline_drift`')
        result = self.run_check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("baseline_drift: title dashboard.cards.baseline_drift missing in de.json", result.stdout)
        self.assertIn("approvals.reed", result.stdout)

    def test_a_ready_card_without_a_component_is_found(self):
        self.edit("frontend/components/dashboard/cardViews.tsx", "  reports_due: () => <ReportsDueCard />,\n};", "};")
        result = self.run_check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("reports_due is ready but has no component", result.stdout)


if __name__ == "__main__":
    unittest.main()
