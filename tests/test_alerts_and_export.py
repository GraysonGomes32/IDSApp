import csv
import json

import ids


def attack_result(sample):
    return ids.analyze_file(sample("sample_attack.csv"))


def test_every_alert_has_required_fields(sample):
    for alert in attack_result(sample).alerts:
        data = alert.to_dict()
        assert data["alert_id"].startswith("ALERT-")
        assert data["timestamp"]
        assert data["source_ip"]
        assert data["severity"] in {"Critical", "High", "Medium", "Low"}
        assert data["evidence"] and all(isinstance(e, str) and e for e in data["evidence"])
        assert len(data["recommended_response"]) > 20
        assert alert.first_seen <= alert.last_seen
        assert alert.timestamp == alert.first_seen


def test_summary_counts(sample):
    result = attack_result(sample)
    s = result.summary
    assert s.total_events == len(result.parse.events)
    assert sum(s.events_by_type.values()) == s.total_events
    assert s.alert_count == len(result.alerts)
    assert sum(s.alerts_by_severity.values()) == s.alert_count
    assert list(s.alerts_by_severity) == ["Critical", "High", "Medium", "Low"]
    assert s.first_event <= s.last_event


def test_events_per_bucket(sample):
    result = attack_result(sample)
    buckets = ids.events_per_bucket(result.parse.events, 20)
    assert len(buckets) == 20
    assert sum(total for _, total, _ in buckets) == len(result.parse.events)
    assert all(bad <= total for _, total, bad in buckets)
    assert ids.events_per_bucket([], 10) == []


def test_export_csv_round_trip(sample, tmp_path):
    result = attack_result(sample)
    path = tmp_path / "alerts.csv"
    ids.export_alerts_csv(result.alerts, path)
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == len(result.alerts)
    assert list(rows[0]) == list(ids.ALERT_CSV_FIELDS)
    assert rows[0]["alert_id"] == "ALERT-0001"
    assert "|" in rows[0]["evidence"]


def test_export_csv_neutralises_formulas(tmp_path):
    alert = ids.Alert(
        alert_id="ALERT-0001", timestamp=ids.parse_timestamp("2026-01-01 00:00:00"),
        source_ip="1.1.1.1", rule="r", title="=HYPERLINK(\"x\")", severity=ids.Severity.LOW,
        evidence=["e"], recommended_response="r", event_count=1,
        first_seen=ids.parse_timestamp("2026-01-01 00:00:00"),
        last_seen=ids.parse_timestamp("2026-01-01 00:00:00"),
    )
    path = tmp_path / "a.csv"
    ids.export_alerts_csv([alert], path)
    with open(path, newline="", encoding="utf-8") as fh:
        row = next(csv.DictReader(fh))
    assert row["title"].startswith("'=")


def test_export_json(sample, tmp_path):
    result = attack_result(sample)
    path = tmp_path / "report.json"
    ids.export_report_json(result, path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["source_file"] == "sample_attack.csv"
    assert data["summary"]["alert_count"] == len(result.alerts)
    assert data["detection_config"]["port_scan_threshold"] == 15
    assert len(data["alerts"]) == len(result.alerts)


def test_export_html(sample, tmp_path):
    result = attack_result(sample)
    path = tmp_path / "report.html"
    ids.export_report_html(result, path)
    text = path.read_text(encoding="utf-8")
    assert text.startswith("<!doctype html>")
    assert "203.0.113.45" in text
    assert text.count('class="pill"') == len(result.alerts)


def test_html_escapes_untrusted_values(write_csv, tmp_path):
    path = write_csv(
        "timestamp,src_ip,dst_ip,dst_port,protocol,event_type,username\n"
        + "\n".join(
            f"2026-01-01 12:00:0{i},10.0.0.1,10.0.0.5,22,TCP,login_failure,<script>x</script>" for i in range(6)
        ),
        name="evil.csv",
    )
    result = ids.analyze_file(path)
    out = tmp_path / "r.html"
    ids.export_report_html(result, out)
    html = out.read_text(encoding="utf-8")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_text_report(sample):
    text = ids.format_text_report(attack_result(sample))
    assert "CRITICAL" in text
    assert "Response:" in text


def test_cli(sample, tmp_path, capsys):
    out = tmp_path / "out.json"
    code = ids.main([sample("sample_attack.csv"), "--json", str(out)])
    assert code == 1  # alerts found
    assert out.exists()
    assert "ALERT-0001" in capsys.readouterr().out
    assert ids.main([sample("sample_normal.csv")]) == 0
    assert ids.main(["/missing.csv"]) == 2
    assert ids.main([sample("sample_normal.csv"), "--volume-threshold", "0"]) == 2
