"""Check that a hunt's code, title, and SPL agree across the catalog and download."""
import configparser
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GROUPS = {
    "web": [f"W{i}" for i in range(1, 8)],
    "identity": [f"I{i}" for i in range(1, 9)],
    "endpoint": [f"E{i}" for i in range(1, 6)],
    "network": ["N1"],
    "cloud": ["C1", "C2"],
    "correlation": ["CAP"],
    "cloud-followups": ["F1", "F2", "F3", "F4"],
    "execution-host": ["H1"],
}


class FieldGuideTests(unittest.TestCase):
    def test_hunt_cards_match_the_saved_searches(self):
        searches = configparser.ConfigParser(interpolation=None)
        with (ROOT / "splunk/artex-manual-searches.conf").open(encoding="utf-8") as stream:
            searches.read_file(stream)
        index = (ROOT / "hunts/README.md").read_text(encoding="utf-8")
        verified = set()
        for group, expected in GROUPS.items():
            markdown = (ROOT / f"hunts/{group}.md").read_text(encoding="utf-8")
            cards = re.split(r"^## (\w+) · (.+)$", markdown, flags=re.MULTILINE)
            self.assertEqual(cards[1::3], expected, group)
            for code, title, body in zip(cards[1::3], cards[2::3], cards[3::3]):
                with self.subTest(hunt=code):
                    self.assertIn(f'({group}.md#{code.lower()})', index)
                    self.assertIn(f'<a name="{code.lower()}"></a>', markdown)
                    self.assertIn("**Required telemetry**", body)
                    self.assertIn("**Investigate a match**", body)
                    self.assertIn("**Interpretation**", body)
                    blocks = re.findall(r"^```spl\n(.*?)\n```$", body, re.MULTILINE | re.DOTALL)
                    self.assertEqual(len(blocks), 1)
                    stanza = "Operation ARTEX Freeze - " + title
                    search = searches[stanza]
                    self.assertTrue(search["description"].startswith(code + "."))
                    self.assertEqual(search["enableSched"], "0")
                    self.assertNotIn("cron_schedule", search)
                    self.assertFalse(any(k.startswith("action.") or k == "actions" for k in search))
                    self.assertEqual(" ".join(line.strip() for line in blocks[0].splitlines()), search["search"])
                    verified.add(stanza)
        self.assertEqual(len(verified), 29)
        self.assertEqual(verified, set(searches.sections()))
