"""Stage 67: the Commands chip on the live feed."""
import unittest
from pathlib import Path


HTML = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text(encoding="utf-8")


class CommandsChip(unittest.TestCase):
    def test_the_page_has_a_commands_filter_and_row_kind(self):
        self.assertIn('["shell", "Commands"]', HTML)
        self.assertRegex(HTML, r'kind: "shell"')

    def test_the_wording_says_persistence(self):
        self.assertNotIn("Measured accuracy", HTML)
        self.assertIn("Measured persistence", HTML)

    def test_the_server_accepts_the_shell_kind(self):
        from uninvited import app as appmod
        src = Path(appmod.__file__).read_text(encoding="utf-8")
        self.assertRegex(src, r'kind not in \("exploit", "shell"\)')

    def test_the_store_query_asks_for_command_rows(self):
        from uninvited import store
        src = Path(store.__file__).read_text(encoding="utf-8")
        self.assertIn("'$[0]') = 'shell'", src)


if __name__ == "__main__":
    unittest.main()
