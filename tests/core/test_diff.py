import re
import unittest

from detection_tooling.diff import describe_change


class DescribeChangeTests(unittest.TestCase):
    def test_short_values_read_kibana_then_local(self):
        self.assertEqual(describe_change("severity", "high", "low"), ["high -> low"])
        self.assertEqual(describe_change("risk_score", 73, 21), ["73 -> 21"])
        self.assertEqual(describe_change("name", "Old name", "New name"), ['"Old name" -> "New name"'])
        self.assertEqual(describe_change("interval", None, "10m"), ["(not set) -> 10m"])

    def test_list_items_show_what_push_adds_and_removes(self):
        self.assertEqual(
            describe_change("tags", ["OS: Linux", "Noise: Low"], ["OS: Linux", "Domain: LLM"]),
            ["+Domain: LLM  -Noise: Low"],
        )
        long_items = [f"https://example.com/{'x' * 40}/{index}" for index in range(8)]
        lines = describe_change("references", [], long_items)
        self.assertEqual(lines[0], "8 added")
        self.assertEqual(lines[1], f"+ {long_items[0]}")
        self.assertEqual(lines[-1], "+ ... 3 more")
        self.assertEqual(len(describe_change("references", [], long_items, full=True)), 9)

    def test_structured_items_get_readable_labels(self):
        kibana = [{"name": "process.name", "type": "keyword"}]
        local = kibana + [{"name": "process.pid", "type": "long"}]
        self.assertEqual(describe_change("required_fields", kibana, local), ["+process.pid (long)"])

        def threat(*subtechniques):
            return [{
                "framework": "MITRE ATT&CK",
                "tactic": {"id": "TA0003", "name": "Persistence"},
                "technique": [{"id": "T1098", "name": "Account Manipulation", "subtechnique": [
                    {"id": sub_id, "name": name} for sub_id, name in subtechniques
                ]}],
            }]

        self.assertEqual(
            describe_change("threat", threat(), threat(("T1098.001", "Additional Cloud Credentials"))),
            ["+T1098.001 Additional Cloud Credentials"],
        )

    def test_reordered_lists_say_so(self):
        tags = [f"Tag number {index:02}" for index in range(6)]
        self.assertEqual(describe_change("tags", tags, list(reversed(tags))), ["same items in a different order"])

    def test_text_shows_a_summary_and_optionally_the_diff(self):
        kibana = "process where\n  process.name == \"cmd.exe\" and\n  process.args == \"/c\"\n"
        local = "process where\n  process.name == \"pwsh.exe\" and\n  process.args == \"/c\"\n"
        self.assertEqual(describe_change("query", kibana, local), ["1 line changed"])
        self.assertEqual(describe_change("query", kibana, local, full=True), [
            "1 line changed",
            "  process where",
            '-   process.name == "cmd.exe" and',
            '+   process.name == "pwsh.exe" and',
            '    process.args == "/c"',
        ])
        self.assertEqual(describe_change("note", None, "line one\nline two"), ["added (2 lines)"])
        self.assertEqual(describe_change("setup", "## Setup\nlong text\n", None), ["removed"])
        self.assertEqual(describe_change("query", "a\nb", "a\nb\nc\nd"), ["2 lines added, 0 removed"])

    def test_small_mappings_are_shown_whole(self):
        self.assertEqual(
            describe_change("threshold", {"field": ["host.id"], "value": 5}, {"field": ["host.id"], "value": 10}),
            ['{"field": ["host.id"], "value": 5} -> {"field": ["host.id"], "value": 10}'],
        )

    def test_colors_distinguish_old_and_new_values_without_changing_the_diff(self):
        cases = [
            ("severity", "high", "low"),
            ("tags", ["OS: Linux", "Noise: Low"], ["OS: Linux", "Domain: LLM"]),
            ("references", ["https://example.com/old/" + "x" * 50], ["https://example.com/new/" + "x" * 50]),
            ("query", "process where\n  process.name == 'cmd.exe'", "process where\n  process.name == 'pwsh.exe'"),
            ("threshold", {"field": ["host.id"], "value": 5}, {"field": ["host.id"], "value": 10}),
        ]
        for field, before, after in cases:
            with self.subTest(field=field):
                colored = describe_change(field, before, after, full=True, color=True)
                plain = describe_change(field, before, after, full=True)
                self.assertEqual([re.sub(r"\x1b\[[0-9;]*m", "", line) for line in colored], plain)
                self.assertIn("\033[31m", "\n".join(colored))
                self.assertIn("\033[32m", "\n".join(colored))


if __name__ == "__main__":
    unittest.main()
