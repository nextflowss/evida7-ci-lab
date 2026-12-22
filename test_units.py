import unittest
from units import total

class TotalTest(unittest.TestCase):
    def test_total(self):
        self.assertEqual(total([0, 3, 4]), 7)
        self.assertEqual(total([]), 0)

    def test_invalid(self):
        for value in (-1, True, "3"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                total([value])
