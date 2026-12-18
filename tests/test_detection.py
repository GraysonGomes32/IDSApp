import pytest

import ids
from conftest import make_event

CFG = ids.DetectionConfig()


def failures(n, src="203.0.113.9", spacing=5, start=0, user="admin"):
    return [make_event(start + i * spacing, src=src, etype="login_failure", user=user) for i in range(n)]


# ---- repeated failed logins ----------------------------------------------- #


def test_below_threshold_is_quiet():
    assert ids.detect_failed_logins(failures(CFG.failed_login_threshold - 1), CFG) == []


def test_threshold_triggers_medium():
    alerts = ids.detect_failed_logins(failures(CFG.failed_login_threshold), CFG)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.severity is ids.Severity.MEDIUM
    assert alert.source_ip == "203.0.113.9"
    assert alert.event_count == CFG.failed_login_threshold
    assert alert.rule == ids.RULE_FAILED_LOGINS


def test_double_threshold_is_high():
    alerts = ids.detect_failed_logins(failures(CFG.failed_login_threshold * 2), CFG)
    assert alerts[0].severity is ids.Severity.HIGH


def test_failures_spread_outside_window_do_not_trigger():
    spacing = CFG.failed_login_window  # one failure per window
    assert ids.detect_failed_logins(failures(10, spacing=spacing), CFG) == []


def test_success_after_failures_is_critical():
    events = failures(6) + [make_event(40, src="203.0.113.9", etype="login_success", user="admin")]
    alert = ids.detect_failed_logins(events, CFG)[0]
    assert alert.severity is ids.Severity.CRITICAL
    assert any("SUCCESSFUL login" in e for e in alert.evidence)
    assert "compromise" in alert.recommended_response


def test_success_from_other_ip_does_not_escalate():
    events = failures(6) + [make_event(40, src="10.9.9.9", etype="login_success")]
    assert ids.detect_failed_logins(events, CFG)[0].severity is ids.Severity.MEDIUM


def test_sources_are_tracked_separately():
    events = failures(3, src="1.1.1.1") + failures(3, src="2.2.2.2")
    assert ids.detect_failed_logins(sorted(events, key=lambda e: e.timestamp), CFG) == []


def test_usernames_in_evidence():
    events = failures(3, user="root") + failures(3, user="admin", start=20)
    alert = ids.detect_failed_logins(sorted(events, key=lambda e: e.timestamp), CFG)[0]
    assert any("root (3)" in e and "admin (3)" in e for e in alert.evidence)


# ---- port scans ----------------------------------------------------------- #


def scan(ports, src="45.33.32.156", dst="10.0.0.5", spacing=0.5, start=0, etype="connection_denied"):
    return [make_event(start + i * spacing, src=src, dst=dst, port=p, etype=etype) for i, p in enumerate(ports)]


def test_port_scan_detected():
    alerts = ids.detect_port_scans(scan(range(1, CFG.port_scan_threshold + 1)), CFG)
    assert len(alerts) == 1
    assert alerts[0].severity is ids.Severity.MEDIUM
    assert alerts[0].targets == ["10.0.0.5"]
    assert "15 distinct ports" in alerts[0].evidence[0]


def test_repeated_single_port_is_not_a_scan():
    assert ids.detect_port_scans(scan([443] * 50), CFG) == []


def test_slow_scan_outside_window_is_ignored():
    slow = scan(range(1, 31), spacing=CFG.port_scan_window / 5)
    assert ids.detect_port_scans(slow, CFG) == []


def test_wide_scan_is_high():
    alerts = ids.detect_port_scans(scan(range(1, CFG.port_scan_threshold * 3 + 1), spacing=0.1), CFG)
    assert alerts[0].severity is ids.Severity.HIGH


def test_wide_multi_host_scan_is_critical():
    events = scan(range(1, 60), spacing=0.1) + scan(range(1, 20), dst="10.0.0.8", start=10, spacing=0.1)
    alerts = ids.detect_port_scans(sorted(events, key=lambda e: e.timestamp), CFG)
    assert len(alerts) == 1  # one alert per scanning source
    assert alerts[0].severity is ids.Severity.CRITICAL
    assert any("2 different hosts" in e for e in alerts[0].evidence)


def test_login_events_are_not_counted_as_scan():
    events = [make_event(i, port=1000 + i, etype="login_failure") for i in range(30)]
    assert ids.detect_port_scans(events, CFG) == []


# ---- connection volume ---------------------------------------------------- #


def burst(n, src="10.0.1.77", spacing=0.1, nbytes=1000):
    return [make_event(i * spacing, src=src, dst="185.220.101.4", port=443, nbytes=nbytes) for i in range(n)]


@pytest.mark.parametrize(
    "multiple, severity",
    [(1, ids.Severity.LOW), (2, ids.Severity.MEDIUM), (5, ids.Severity.HIGH)],
)
def test_volume_severity_levels(multiple, severity):
    events = burst(CFG.volume_threshold * multiple, spacing=CFG.volume_window / (CFG.volume_threshold * multiple + 1))
    alerts = ids.detect_unusual_volume(events, CFG)
    assert len(alerts) == 1
    assert alerts[0].severity is severity


def test_volume_below_threshold_is_quiet():
    assert ids.detect_unusual_volume(burst(CFG.volume_threshold - 1), CFG) == []


def test_volume_spread_over_time_is_quiet():
    events = burst(500, spacing=CFG.volume_window / 10)
    assert ids.detect_unusual_volume(events, CFG) == []


def test_volume_evidence_includes_bytes():
    alert = ids.detect_unusual_volume(burst(150, nbytes=2000), CFG)[0]
    assert any("300,000 bytes" in e for e in alert.evidence)


# ---- engine as a whole ---------------------------------------------------- #


def test_run_detection_assigns_sorted_ids():
    events = scan(range(1, 20), start=100) + failures(6, src="9.9.9.9")
    alerts = ids.run_detection(events)
    assert [a.alert_id for a in alerts] == ["ALERT-0001", "ALERT-0002"]
    assert alerts[0].timestamp <= alerts[1].timestamp
    assert alerts[0].rule == ids.RULE_FAILED_LOGINS


def test_custom_config_changes_results():
    events = failures(3)
    assert ids.run_detection(events) == []
    strict = ids.DetectionConfig(failed_login_threshold=3)
    assert len(ids.run_detection(events, strict)) == 1


def test_invalid_config_rejected():
    with pytest.raises(ValueError):
        ids.run_detection([], ids.DetectionConfig(port_scan_threshold=0))


def test_no_events_no_alerts():
    assert ids.run_detection([]) == []


def test_normal_sample_is_clean(sample):
    result = ids.analyze_file(sample("sample_normal.csv"))
    assert result.alerts == []


def test_attack_sample_finds_every_attack(sample):
    result = ids.analyze_file(sample("sample_attack.csv"))
    found = {(a.rule, a.source_ip): a.severity for a in result.alerts}
    assert found[(ids.RULE_FAILED_LOGINS, "203.0.113.45")] is ids.Severity.CRITICAL
    assert found[(ids.RULE_FAILED_LOGINS, "198.51.100.23")] is ids.Severity.MEDIUM
    assert found[(ids.RULE_PORT_SCAN, "45.33.32.156")] is ids.Severity.CRITICAL
    assert found[(ids.RULE_VOLUME, "10.0.1.77")] is ids.Severity.HIGH
    # Nothing from the ordinary workstations.
    assert not any(a.source_ip.startswith("10.0.1.") and a.source_ip != "10.0.1.77" for a in result.alerts)
