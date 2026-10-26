"""Inspect .Z code grouping and transitions without decoding strings."""
from collections import Counter
import json
from pathlib import Path


def inspect(data):
    width, next_code, position = 9, 257 if data[2] & 128 else 256, 3
    counts = Counter()
    clear, group, bit = 0, b"", 0
    maximum = data[2] & 31
    while True:
        if bit >= len(group) * 8:
            group = data[position:position + width]
            position += len(group); bit = 0
        if bit + width > len(group) * 8: break
        code = (int.from_bytes(group, "little") >> bit) & ((1 << width) - 1)
        bit += width; counts[width] += 1
        if data[2] & 128 and code == 256:
            clear += 1; width = 9; next_code = 257; group = b""; bit = 0
            continue
        if next_code < (1 << maximum):
            next_code += 1
            if next_code > (1 << width) and width < maximum:
                width += 1; group = b""; bit = 0
    return dict(code_widths=dict(counts), clear=clear)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    print(json.dumps({p.name: inspect(p.read_bytes()) for p in sorted(root.glob("*.z"))}, indent=2))
