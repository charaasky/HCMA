import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'architecture/dashboard'))
from skill_index import SkillIndex, card_text, is_multilingual_model


class SkillIndexTests(unittest.TestCase):
    def test_index_and_helpers(self):
        index = SkillIndex(cards={'lamp': 'light bulb'}, model=None)
        self.assertEqual(index.cards, {'lamp': 'light bulb'})
        self.assertIsNone(index.model)
        self.assertEqual(index.top_k(text='light')[0][0], 'lamp')
        self.assertTrue(index.encode(text='light'))
        self.assertFalse(index.uses_embeddings)
        self.assertEqual(card_text({'a': 'b'}), 'a b')
        self.assertTrue(is_multilingual_model('multilingual-e5-small'))


if __name__ == '__main__':
    unittest.main()
