"""Measure key rotation while real hybrid mTLS requests continue on one listener."""

import argparse
from contextlib import ExitStack
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
from threading import Condition, Event, Thread
from time import perf_counter

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from benchmarks.handshake.run import summarize
from benchmarks.handshake.tls import listener, openssl
from pki.ca.generate import SERVER_NAME, generate
from pki.rotation.issuers import LocalIssuer
from pki.rotation.lab import LabService
from pki.rotation.manage import RotationStore


def measure(rotations):
    if rotations < 1:
        raise ValueError("At least one rotation is required")
    rows = []
    changes = []
    stopped = Event()
    recorded = Condition()
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        authority = root / "ca"
        generate(authority)
        store = RotationStore(root / "service", "server", SERVER_NAME, authority / "ca.crt")
        issuer = LocalIssuer(authority)
        initial = store.rotate(issuer)
        run_start = perf_counter()
        service = LabService(stack, stack.enter_context(listener()), store, authority)

        def probe():
            while not stopped.is_set():
                start = perf_counter()
                try:
                    with service.connect() as session:
                        session.request()
                        row = {"status": "passed", "serial": session.credential.serial, "group": session.group}
                except (OSError, RuntimeError, ValueError) as error:
                    row = {"status": "failed", "error": str(error)}
                end = perf_counter()
                with recorded:
                    rows.append({**row, "start_ms": 1000 * (start - run_start),
                                 "duration_ms": 1000 * (end - start)})
                    recorded.notify_all()
                stopped.wait(0.003)

        def observe(serial):
            def completed():
                return next((row for row in rows if row.get("serial") == serial), None)

            with recorded:
                row = recorded.wait_for(completed, timeout=8)
                if not row:
                    raise RuntimeError(f"The new serial {serial} did not serve a successful request")
                return row["start_ms"] + row["duration_ms"]

        worker = Thread(target=probe, name="rotation-probe", daemon=True)
        worker.start()
        try:
            observe(initial.serial)
            for number in range(1, rotations + 1):
                start = perf_counter()
                renewed = store.rotate(issuer, force=True)
                finish = perf_counter()
                if renewed is None:
                    raise RuntimeError("A scheduled rotation did not publish a new certificate")
                observed_ms = observe(renewed.serial)
                changes.append({
                    "rotation": number, "serial": renewed.serial, "start_ms": 1000 * (start - run_start),
                    "activation_ms": 1000 * (finish - start),
                    "first_observed_ms": observed_ms - 1000 * (start - run_start),
                })
        finally:
            stopped.set()
            worker.join(timeout=8)
        if worker.is_alive():
            raise RuntimeError("Rotation probe did not stop")

    for row in rows:
        row["during_rotation"] = any(
            row["start_ms"] <= item["start_ms"] + item["activation_ms"]
            and row["start_ms"] + row["duration_ms"] >= item["start_ms"]
            for item in changes
        )
    during = [row for row in rows if row["during_rotation"]]
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "openssl": openssl().version,
        "method": "One TCP loopback listener and a probe thread using fresh hybrid mTLS for each ping/pong",
        "issuer": "local P-256 lab CA, freshly generated leaf private key for every rotation",
        "initial_serial": initial.serial,
        "rotation_count": rotations,
        "activation_ms": summarize([item["activation_ms"] for item in changes]),
        "first_observed_ms": summarize([item["first_observed_ms"] for item in changes]),
        "requests": len(rows),
        "passed": sum(row["status"] == "passed" for row in rows),
        "requests_during_rotation": len(during),
        "passed_during_rotation": sum(row["status"] == "passed" for row in during),
        "rotations": changes,
        "probes": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rotations", type=int, default=10)
    parser.add_argument("--output", type=Path, help="Write JSON and two sibling CSV files")
    args = parser.parse_args()
    result = measure(args.rotations)
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        for suffix, key in (("-changes.csv", "rotations"), ("-probes.csv", "probes")):
            with args.output.with_name(args.output.stem + suffix).open("w", encoding="utf-8", newline="") as out:
                rows = result[key]
                writer = csv.DictWriter(out, fieldnames=list(dict.fromkeys(field for row in rows for field in row)))
                writer.writeheader()
                writer.writerows(rows)
    print(f"{result['rotation_count']} rotations, {result['passed']}/{result['requests']} verified requests, "
          f"{result['passed_during_rotation']}/{result['requests_during_rotation']} overlapping rotation")
    print(f"Activation mean {result['activation_ms']['mean']:.1f} ms, "
          f"first verified new-certificate request mean {result['first_observed_ms']['mean']:.1f} ms")
    return int(result["passed"] != result["requests"] or result["requests_during_rotation"] == 0)


if __name__ == "__main__":
    sys.exit(main())
