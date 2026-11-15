"""Frozen profile-builder fixtures guard byte-identical YAML exports."""
import json
import unittest
from pathlib import Path

from detection_tooling.grouping import group_profile_result
from detection_tooling.profiles import dump_profile_yaml


class ProfilePortParityTests(unittest.TestCase):
    def test_redundant_defaults_preserve_ported_payloads_and_yaml(self):
        fixtures=json.loads((Path(__file__).parent/'data/profile_parity.json').read_text())
        for fixture in fixtures:
            with self.subTest(scenario=fixture['scenario'],use_tags=fixture['use_tags']):
                grouped=group_profile_result(fixture['profile'],fixture['rules'],fixture['desired'],
                                             use_tags=fixture['use_tags'])
                self.assertEqual(grouped.payload,fixture['expected'])
                self.assertEqual(dump_profile_yaml(grouped.payload,fixture['names']),fixture['yaml'])
