import hashlib
import json
import unittest
import app


class TestApp(unittest.TestCase):
    def test_fib(self):
        expected = [0, 1, 1, 2, 3, 5, 8, 13, 21, 34]
        for i in range(10):
            self.assertEqual(app.fib(i), expected[i])
        self.assertEqual(app.fib(200) % 1000, 525)

    def test_digest_small(self):
        with open("/root/project/app.py", "rb") as f:
            self.assertEqual(
                app.digest_file("/root/project/app.py"),
                hashlib.sha256(f.read()).hexdigest(),
            )

    def test_digest_data(self):
        d = app.digest_file("/root/project/data.bin")
        self.assertEqual(len(d), 64)
        self.assertEqual(d, app.digest_file("/root/project/data.bin"))

    def test_summary(self):
        s = app.summarize("the quick brown fox jumps over the lazy dog")
        self.assertEqual(s["words"], 9)
        self.assertEqual(s["unique"], 8)
        self.assertEqual(s["longest"], "quick")

    def test_roundtrip(self):
        for i in range(50):
            blob = json.dumps({"i": i, "v": list(range(i))}).encode()
            self.assertEqual(json.loads(blob.decode()), {"i": i, "v": list(range(i))})
            self.assertEqual(len(hashlib.sha256(blob).hexdigest()), 64)


if __name__ == "__main__":
    unittest.main()
