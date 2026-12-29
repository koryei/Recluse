import hashlib


def fib(n):
    a, b = 0, 1
    for _ in range(n):
        a, b = b, a + b
    return a


def digest_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def summarize(text):
    words = text.split()
    return {
        "words": len(words),
        "unique": len(set(words)),
        "longest": max(words, key=len) if words else "",
    }
