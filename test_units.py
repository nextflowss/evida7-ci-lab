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

    def test_single_pass_iterators(self):
        self.assertEqual(total(iter([0, 3, 4])), 7)
        self.assertEqual(total(iter([])), 0)
        for invalid in (-1, True, "3"):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                total(iter([1, invalid, 2]))
