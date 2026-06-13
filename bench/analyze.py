"""
analyze.py — 讀效能量測 CSV,輸出中位數 / p95 / 標準差,供比較矩陣使用。

CSV 欄位(由 secure_agent 的 benchmark 模式輸出):
    backend,payload_bytes,iteration,latency_ns
    software,1024,0,53000
    tee,1024,0,812000
    ...

用法:
    python analyze.py bench_result.csv
"""
import csv
import io
import statistics
import sys
from collections import defaultdict

if hasattr(sys.stdout, "reconfigure"):  # Windows cp950 → UTF-8(µ 符號)
    sys.stdout.reconfigure(encoding="utf-8")


def _read_text(path: str) -> str:
    """讀檔並容忍 BOM / UTF-16(PowerShell `>` 重導常產生 UTF-16-LE)。"""
    with open(path, "rb") as f:
        raw = f.read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw.decode("utf-8-sig")
    return raw.decode("utf-8", errors="replace")


def main(path: str):
    groups: dict[tuple, list[int]] = defaultdict(list)
    for row in csv.DictReader(io.StringIO(_read_text(path))):
        key = (row["backend"], int(row["payload_bytes"]))
        groups[key].append(int(row["latency_ns"]))

    print(f"{'backend':10} {'payload':>9} {'median(µs)':>12} {'p95(µs)':>10} {'stdev(µs)':>11} {'n':>5}")
    print("-" * 62)
    for (backend, payload) in sorted(groups):
        xs = sorted(groups[(backend, payload)])
        med = statistics.median(xs) / 1000
        p95 = xs[int(len(xs) * 0.95) - 1] / 1000
        sd = (statistics.pstdev(xs) / 1000) if len(xs) > 1 else 0.0
        print(f"{backend:10} {payload:>9} {med:>12.1f} {p95:>10.1f} {sd:>11.1f} {len(xs):>5}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python analyze.py <bench_result.csv>")
        sys.exit(1)
    main(sys.argv[1])
