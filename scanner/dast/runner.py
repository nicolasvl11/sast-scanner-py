"""Runs DAST probes against a target and collects UnifiedFindings."""
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple

from ..core.findings import UnifiedFinding
from .client import HttpClient
from .probes import ALL_PROBES, Probe, ProbeSkipped


@dataclass
class ProbeResult:
    """How one probe ended. Only "found" and "ok" mean the probe really ran."""
    id: str
    name: str
    status: str  # found | ok | skipped | error
    detail: str = ""


def run_probes(base_url: str, probes: Optional[List[Probe]] = None, timeout: float = 15.0,
               verbose: bool = False) -> Tuple[List[UnifiedFinding], List[ProbeResult]]:
    client = HttpClient(base_url, timeout=timeout)
    probes = probes if probes is not None else ALL_PROBES
    findings: List[UnifiedFinding] = []
    results: List[ProbeResult] = []
    for probe in probes:
        try:
            found = probe.run(client)
            findings.extend(found)
            results.append(ProbeResult(probe.id, probe.name, "found" if found else "ok"))
            if verbose:
                mark = "FOUND" if found else "ok"
                print(f"  [{mark}] {probe.id} {probe.name}", file=sys.stderr)
        except ProbeSkipped as e:  # always shown: a skipped probe is not a clean result
            results.append(ProbeResult(probe.id, probe.name, "skipped", str(e)))
            print(f"  [skipped] {probe.id}: {e}", file=sys.stderr)
        except Exception as e:  # a probe failing must not abort the scan
            results.append(ProbeResult(probe.id, probe.name, "error", str(e)))
            print(f"  [error] {probe.id}: {e}", file=sys.stderr)
    return findings, results


def run_dast(base_url: str, probes: Optional[List[Probe]] = None,
             timeout: float = 15.0, verbose: bool = False) -> List[UnifiedFinding]:
    """Findings only. Use run_probes to know whether every probe ran."""
    return run_probes(base_url, probes, timeout, verbose)[0]
