import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.game_focus import classify_running_process, MAX_PROCESSES


class GameFocusClassificationTests(unittest.TestCase):
    def test_game_library_process_is_protected(self):
        with tempfile.TemporaryDirectory() as root:
            exe = str(Path(root) / "steamapps" / "common" / "ExampleGame" / "game.exe")
            result = classify_running_process("game.exe", exe, [root])
        self.assertEqual(result["group"], "Game process")
        self.assertEqual(result["action"], "Protected")

    def test_security_process_is_protected(self):
        result = classify_running_process("MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe")
        self.assertEqual(result["group"], "Security software")
        self.assertEqual(result["action"], "Protected")

    def test_known_user_app_is_review_only(self):
        result = classify_running_process("Spotify.exe", r"C:\Users\User\AppData\Local\Spotify\Spotify.exe")
        self.assertEqual(result["action"], "Review manually")
        self.assertIn("recognise it", result["reason"])

    def test_unknown_process_is_never_marked_safe_to_close(self):
        result = classify_running_process("unknown-helper.exe", r"C:\Temp\unknown-helper.exe")
        self.assertEqual(result["action"], "Do not change")

    def test_windows_process_is_protected(self):
        result = classify_running_process("custom.exe", r"C:\Windows\System32\custom.exe")
        self.assertEqual(result["action"], "Protected")

    def test_process_limit_is_bounded(self):
        self.assertEqual(MAX_PROCESSES, 1500)


if __name__ == "__main__":
    unittest.main()
