import unittest
from unittest.mock import patch
from types import SimpleNamespace

from core.security import defender_status


class DefenderStatusTests(unittest.TestCase):
    @patch("core.security.shutil.which", return_value=r"C:\Defender\MpCmdRun.exe")
    @patch("core.security.subprocess.run")
    def test_status_query_includes_pua_and_realtime_protection(self, run, _which):
        run.return_value = SimpleNamespace(returncode=0, stdout='{"PUAProtection":1}', stderr="")
        output, utility = defender_status()
        command = run.call_args.args[0][-1]
        self.assertIn("Get-MpPreference", command)
        self.assertIn("PUAProtection", command)
        self.assertIn("DisableRealtimeMonitoring", command)
        self.assertEqual(utility, r"C:\Defender\MpCmdRun.exe")


if __name__ == "__main__":
    unittest.main()
