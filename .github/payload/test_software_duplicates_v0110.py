import unittest
from core.software import find_multiple_installed_versions


class MultipleSoftwareVersionsTests(unittest.TestCase):
    def test_reports_same_product_with_multiple_versions(self):
        rows = [
            {"name": "Example Editor", "publisher": "Example Ltd", "version": "1.0"},
            {"name": "Example Editor", "publisher": "Example Ltd", "version": "2.0"},
        ]
        groups = find_multiple_installed_versions(rows)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["versions"], ["1.0", "2.0"])
        self.assertIn("verify", groups[0]["assessment"].casefold())

    def test_different_publishers_are_not_grouped(self):
        rows = [
            {"name": "Example Editor", "publisher": "Publisher A", "version": "1.0"},
            {"name": "Example Editor", "publisher": "Publisher B", "version": "2.0"},
        ]
        self.assertEqual(find_multiple_installed_versions(rows), [])

    def test_shared_runtimes_are_excluded(self):
        rows = [
            {"name": "Microsoft Visual C++ Redistributable", "publisher": "Microsoft", "version": "2015"},
            {"name": "Microsoft Visual C++ Redistributable", "publisher": "Microsoft", "version": "2022"},
            {"name": ".NET Runtime", "publisher": "Microsoft", "version": "6"},
            {"name": ".NET Runtime", "publisher": "Microsoft", "version": "8"},
        ]
        self.assertEqual(find_multiple_installed_versions(rows), [])


if __name__ == "__main__":
    unittest.main()
