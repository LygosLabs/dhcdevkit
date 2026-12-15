import unittest

from feed import MAX_BYTES, cents, event_id

START = 1_800_000_000
CANDLE = b"[1800000000,89400,89500,89420,89485.13,0.25]"


class RecordedCandles(unittest.TestCase):
    def test_minute_and_price(self):
        other = CANDLE.replace(b"1800000000", b"1799999940")
        for t in (START + 60, START + 360):
            self.assertEqual(
                cents(b"[" + other + b"," + CANDLE + b"]", START, t), 8948513
            )
        self.assertNotEqual(event_id(START), event_id(START + 60))
        with self.assertRaises(ValueError):
            event_id(START + 1)

    def test_invalid_samples(self):
        for data in (
            CANDLE + b"," + CANDLE,
            CANDLE.replace(b"1800000000", b"1799999940"),
            CANDLE.replace(b"89485.13", b"89485.130000000000000000000000000000001"),
            CANDLE.replace(b"89485.13", b"89485.135"),
            CANDLE.replace(b"89485.13", b"0"),
            CANDLE.replace(b"89485.13", b"true"),
            CANDLE.replace(b"89485.13", b"NaN"),
            CANDLE.replace(b"0.25", b"0"),
            CANDLE.replace(b"89500", b"89410"),
            b"[]",
            b"0" * MAX_BYTES,
            b"[1800000000,1,42949673,10,42949672.96,1]",
        ):
            with self.assertRaises(ValueError):
                cents(b"[" + data + b"]", START, START + 120)
        for t in (START + 59, START + 361):
            with self.assertRaises(ValueError):
                cents(b"[" + CANDLE + b"]", START, t)


if __name__ == "__main__":
    unittest.main()
