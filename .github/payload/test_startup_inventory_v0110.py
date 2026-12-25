import unittest

try:
    import winreg
except ImportError:
    winreg = None


@unittest.skipIf(winreg is None, "Windows registry is unavailable")
class ExpandedStartupLocationsTests(unittest.TestCase):
    def test_inventory_includes_runonce_winlogon_appinit_and_boot_locations(self):
        from core.startup import RUN_KEYS
        labels = {label for _root, _path, label in RUN_KEYS}
        self.assertIn("HKCU RunOnce", labels)
        self.assertIn("HKLM RunOnce", labels)
        self.assertIn("Winlogon values", labels)
        self.assertIn("Windows AppInit / Load values", labels)
        self.assertIn("Session Manager boot values", labels)


if __name__ == "__main__":
    unittest.main()
