import unittest
from core.intelligence import classify_cleanup_file


class AuditSpecificCacheExplanationTests(unittest.TestCase):
    def test_overwolf_cache_has_application_specific_explanation(self):
        result = classify_cleanup_file(
            r"C:\Users\Test\AppData\Local\Overwolf\CefBrowserCache\Default\Cache\Cache_Data\data_2",
            4096, 720, "Overwolf cache")
        self.assertTrue(result["selectable"])
        self.assertEqual(result["risk"], "Review")
        self.assertIn("Overwolf", result["reason"])
        self.assertIn("overlays", result["reason"])

    def test_epic_cache_explains_launcher_rebuild_and_game_safety(self):
        result = classify_cleanup_file(
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Cache\data_3",
            4096, 720, "Epic Games Launcher web cache")
        self.assertTrue(result["selectable"])
        self.assertIn("does not remove installed games", result["reason"])

    def test_riot_cache_explains_game_data_is_not_removed(self):
        result = classify_cleanup_file(
            r"C:\Users\Test\AppData\Roaming\Riot Client\Cache\Cache_Data\f_000066",
            4096, 720, "Riot Client cache")
        self.assertTrue(result["selectable"])
        self.assertIn("does not remove games", result["reason"])

    def test_telegram_cache_explains_media_may_be_redownloaded(self):
        result = classify_cleanup_file(
            r"C:\Users\Test\AppData\Roaming\Telegram Desktop\tdata\user_data\cache\0\11\ABCDEF",
            4096, 720, "Telegram Desktop cache")
        self.assertTrue(result["selectable"])
        self.assertIn("media may need to be downloaded again", result["reason"])

    def test_windows_inetcache_container_index_is_protected(self):
        result = classify_cleanup_file(
            r"C:\Users\Test\AppData\Local\Microsoft\Windows\INetCache\IE\container.dat",
            4096, 720, "Windows internet cache")
        self.assertFalse(result["selectable"])
        self.assertEqual(result["risk"], "Protected")
        self.assertIn("index/control file", result["reason"])


if __name__ == "__main__":
    unittest.main()
