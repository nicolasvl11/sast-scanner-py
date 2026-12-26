"""A scan that could not run every probe must never look like a clean one."""
import json

import cli
from scanner.core import report
from scanner.dast import probes
from scanner.dast.client import Response
from scanner.dast.runner import run_probes

DEAD_TARGET = "http://127.0.0.1:1"  # nothing listens here


class FixedStatusProbe(probes.Probe):
    id, name, cwe = "DAST-TEST", "Test probe", "CWE-200"

    def __init__(self, error=None):
        self.error = error

    def run(self, client):
        if self.error:
            raise self.error
        return []


def test_unreachable_target_fails_the_json_scan(tmp_path, monkeypatch, capsys):
    idor = next(p for p in probes.ALL_PROBES if p.id == "DAST-IDOR")
    monkeypatch.setattr(idor, "password", "test-only")
    out = tmp_path / "report.json"

    code = cli.cmd_dast([DEAD_TARGET, "--format", "json", "--output", str(out), "--timeout", "0.2"])

    data = json.loads(out.read_text(encoding="utf-8"))
    assert code == 2
    assert data["complete"] is False
    assert len(data["probes"]) == 8 and {p["status"] for p in data["probes"]} == {"error"}
    assert "[error] DAST-SQLI" in capsys.readouterr().err


def test_every_probe_that_ran_makes_a_complete_report():
    findings, results = run_probes("http://target", probes=[FixedStatusProbe()])
    data = json.loads(report.to_json(findings, "t", results))
    assert data["complete"] is True
    assert data["probes"] == [{"id": "DAST-TEST", "name": "Test probe", "status": "ok", "detail": ""}]


def test_skipped_probe_makes_the_report_incomplete():
    skipped = FixedStatusProbe(probes.ProbeSkipped("no password"))
    findings, results = run_probes("http://target", probes=[skipped])
    assert json.loads(report.to_json(findings, "t", results))["complete"] is False


def test_html_and_console_do_not_say_clean_when_a_probe_failed(capsys):
    findings, results = run_probes("http://target", probes=[FixedStatusProbe(OSError("<refused>"))])
    html = report.to_html(findings, "t", results)
    report.print_console(findings, "t", results)
    console = capsys.readouterr().out
    assert "clean scan" not in html.lower() and "clean scan" not in console.lower()
    assert "DAST-TEST" in html and "&lt;refused&gt;" in html


def test_idor_reports_a_rejected_login(monkeypatch):
    class Unauthorized:
        base_url = "http://target"

        def request(self, *args, **kwargs):
            return Response(401, {}, "", 1)

    monkeypatch.setattr("scanner.dast.runner.HttpClient", lambda *a, **k: Unauthorized())
    _, results = run_probes("http://target", probes=[probes.IdorProbe(password="wrong")])
    assert results[0].status == "error" and "DAST_PASSWORD" in results[0].detail
