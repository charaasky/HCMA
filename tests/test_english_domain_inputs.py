"""English domain input choices must retain the existing calculation semantics."""
import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "architecture" / "scripts"
sys.path.insert(0, str(SCRIPTS))


@unittest.skipUnless(importlib.util.find_spec("pint"), "Pint is required for prototype calculations")
class EnglishDomainInputsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import prototype
        cls.prototype = prototype

    def test_domain_names_resolve_in_english_and_legacy_spanish(self):
        p = self.prototype
        for key, domain in p.DOMAINS.items():
            with self.subTest(domain=key):
                self.assertEqual(p._resolve_domain(domain["nombre"], p.DOMAINS)[0], key)
                for alias in domain.get("legacy_names", []):
                    self.assertEqual(p._resolve_domain(alias, p.DOMAINS)[0], key)

    def test_seismic_zone_aliases_keep_reinforcement_calculation(self):
        p = self.prototype
        base = dict(p.DOMAIN_HABITACION["demo_inputs"])
        for english, spanish in (("low", "baja"), ("moderate", "moderada"), ("high", "alta")):
            with self.subTest(zone=english):
                self.assertEqual(p.calc_room({**base, "zona_sismica": english}),
                                 p.calc_room({**base, "zona_sismica": spanish}))

    def test_supply_aliases_keep_circuit_calculation(self):
        p = self.prototype
        base = dict(p.DOMAIN_NETWORK["demo_inputs"])
        for english, spanish in (("single-phase", "monofasica"), ("three-phase", "trifasica")):
            with self.subTest(phase=english):
                self.assertEqual(p.calculate_electrical_network({**base, "fase": english}),
                                 p.calculate_electrical_network({**base, "fase": spanish}))

    def test_concealed_installation_keeps_conduit_selection(self):
        p = self.prototype
        base = dict(p.DOMAIN_NETWORK["demo_inputs"])
        outputs = {item["name"]: item["value"] for item in p.calculate_electrical_network(base)}
        english = p.electrical_network_notes({**base, "tipo_instalacion": "concealed"}, outputs)
        spanish = p.electrical_network_notes({**base, "tipo_instalacion": "embutida"}, outputs)
        self.assertEqual(english[0], spanish[0])
        self.assertIn("corrugated PVC conduit (concealed)", english[1])
        self.assertIn("corrugated PVC conduit (concealed)", spanish[1])


if __name__ == "__main__":
    unittest.main()
