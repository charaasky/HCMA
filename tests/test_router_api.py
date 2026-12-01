from pathlib import Path
import sys
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / 'architecture/dashboard'), str(root / 'architecture/scripts')]
import router_skills as router


class RouterTests(unittest.TestCase):
    def test_selection_accepts_english_keyword_names(self):
        with patch.object(router, '_skill_ids', return_value=[]), patch.object(router, '_non_stale_uses', return_value={}):
            result = router.select_skill(None, context='test', index=None, high_threshold=0.8, low_threshold=0.3)
            self.assertEqual(result[0], 'abstener')

    def test_creation_accepts_english_keyword_names(self):
        class Memory:
            def write(self, key, value, **kwargs):
                return key, value, kwargs
        with patch.object(router, '_sk', None):
            key, value, meta = router.create_skill(Memory(), context='light', value='example', source='user', cost=2)
            self.assertEqual((key, value), ('skill:light', 'example'))
            self.assertEqual(meta['fuente'], 'user')
            self.assertEqual(meta['meta']['costo'], 2)


if __name__ == '__main__':
    unittest.main()
