"""Compare fresh OpenSSL TLS 1.3 mTLS handshakes on TCP loopback."""

import argparse
from contextlib import ExitStack
import csv
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import platform
import statistics
import sys
import tempfile
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from benchmarks.handshake.tls import CLASSICAL, HYBRID, TLSFailure, exchange, listener, openssl, tls_context
from pki.ca.generate import generate


METRICS = (
    "handshake_ms", "connection_ms", "handshake_cpu_ms", "handshake_cpu_cycles",
    "client_tls_bytes", "server_tls_bytes", "handshake_tls_bytes",
)


def summarize(values):
    if not values:
        return None
    ordered = sorted(values)
    count = len(ordered)
    return {
        "min": ordered[0],
        "max": ordered[-1],
        "mean": statistics.mean(values),
        "median": statistics.median(values),
        "p95": ordered[math.ceil(0.95 * count) - 1],
        "p99": ordered[math.ceil(0.99 * count) - 1],
        "sample_stdev": statistics.stdev(values) if count > 1 else None,
    }


def collect(pki, groups, samples, warmups):
    if samples < 1 or warmups < 0:
        raise ValueError("Choose at least one measured connection and zero or more warm-ups.")
    results = {group: [] for group in groups}
    with ExitStack() as stack, listener() as server:
        contexts = {
            group: (tls_context(stack, pki, group), tls_context(stack, pki, group, server=True))
            for group in groups
        }
        for index in range(-warmups, samples):
            order = groups if index % 2 == 0 else groups[::-1]
            for group in order:
                with ExitStack() as connection:
                    try:
                        row = exchange(connection, server, *contexts[group], group)
                    except (OSError, TLSFailure) as error:
                        if index < 0:
                            raise RuntimeError(f"Warm-up failed for {group}: {error}") from error
                        row = {"status": "failed", "error": str(error)}
                    else:
                        row["status"] = "passed"
                    if index >= 0:
                        results[group].append({"sample": index + 1, **row})

    summaries = []
    for group, rows in results.items():
        successes = [row for row in rows if row["status"] == "passed"]
        summaries.append({
            "group": group,
            "samples": samples,
            "successes": len(successes),
            "failures": samples - len(successes),
            "success_rate_pct": 100 * len(successes) / samples,
            "failure_rate_pct": 100 * (samples - len(successes)) / samples,
            "statistics": {
                metric: summarize([row[metric] for row in successes if row[metric] is not None])
                for metric in METRICS
            },
            "measurements": rows,
        })
    return summaries


def measure(pki, group, n):
    return collect(Path(pki), (group,), samples=n, warmups=0)[0]


def compare(pki, samples, warmups):
    results = collect(pki, (CLASSICAL, HYBRID), samples, warmups)
    classical, hybrid = (result["statistics"] for result in results)
    overhead = {}
    for name in METRICS:
        baseline = classical[name]
        alternative = hybrid[name]
        overhead[name] = (
            100 * (alternative["mean"] - baseline["mean"]) / baseline["mean"]
            if baseline and alternative and baseline["mean"] else None
        )
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "openssl": openssl().version,
        "method": {
            "transport": "TCP loopback with in-process OpenSSL client and server",
            "authentication": "P-256 ECDSA mTLS, explicit trust root and exact peer DNS SANs on both sides",
            "profile": "fresh TLS 1.3, one group per profile, no resumption or certificate compression",
            "ordering": "alternate which profile runs first in each pair",
            "warmups_per_group": warmups,
            "handshake_ms": "after TCP accept until both OpenSSL handshakes finish",
            "connection_ms": "before TCP connect through authenticated four-byte request and response",
            "handshake_cpu_ms": "whole-process CPU time for both endpoints and the Python record relay",
            "handshake_cpu_cycles": "Windows current-thread CPU cycles for both endpoints and the relay",
            "process_clock_resolution_ms": 1000 * time.get_clock_info("process_time").resolution,
            "handshake_tls_bytes": "TLS record bytes in both directions, excluding TCP/IP and application data",
            "memory": "per-connection native memory overhead was not measured",
            "statistics": "successful connections only, nearest-rank percentiles and sample standard deviation",
        },
        "results": results,
        "hybrid_mean_overhead_pct": overhead,
    }


def save_csv(path, results):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream, fieldnames=("group", "sample", "status", "negotiated_group", *METRICS, "error"),
        )
        writer.writeheader()
        for result in results:
            writer.writerows({"group": result["group"], **row} for row in result["measurements"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=100, help="measured connections per group")
    parser.add_argument("--warmups", type=int, default=10, help="warm-up connections per group")
    parser.add_argument("--output", type=Path, help="JSON output path (CSV saved next to it by default)")
    parser.add_argument("--csv", type=Path, help="CSV output path")
    parser.add_argument("--summary", action="store_true", help="show the verified counts and headline metrics")
    args = parser.parse_args()
    if args.samples < 1 or args.warmups < 0:
        parser.error("samples must be positive and warmups must be nonnegative")
    csv_path = args.csv or (args.output.with_suffix(".csv") if args.output else None)
    if args.output and csv_path and args.output.resolve() == csv_path.resolve():
        parser.error("JSON and CSV paths must be distinct")

    with tempfile.TemporaryDirectory() as directory:
        pki = Path(directory) / "pki"
        generate(pki)
        result = compare(pki, args.samples, args.warmups)
    data = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(data + "\n", encoding="utf-8")
    elif not args.summary:
        print(data)
    if csv_path:
        save_csv(csv_path, result["results"])
    if args.output or args.summary:
        for profile in result["results"]:
            print(f"{profile['group']}: {profile['successes']}/{profile['samples']} verified handshakes")
            if args.summary and profile["successes"]:
                stats = profile["statistics"]
                latency, size = stats["handshake_ms"], stats["handshake_tls_bytes"]
                print(f"  Mean {latency['mean']:.3f} ms | P95 {latency['p95']:.3f} ms | "
                      f"{size['mean']:.0f} TLS bytes")
    return int(any(profile["failures"] for profile in result["results"]))


if __name__ == "__main__":
    sys.exit(main())
