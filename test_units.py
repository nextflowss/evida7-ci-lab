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

    def test_single_use_iterable(self):
        self.assertEqual(total(value for value in [0, 3, 4]), 7)
        self.assertEqual(total(iter(())), 0)
        self.assertEqual(total((1, 2)), 3)
        with self.assertRaises(ValueError):
            total(value for value in [1, True])
        with self.assertRaises(ValueError):
            total(value for value in [1, -1])
