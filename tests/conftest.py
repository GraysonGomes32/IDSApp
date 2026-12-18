import os
import sys
from datetime import datetime, timedelta

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import ids  # noqa: E402

SAMPLE_DIR = os.path.join(ROOT, "sample_logs")
HEADER = "timestamp,src_ip,dst_ip,dst_port,protocol,event_type,username,bytes"
BASE = datetime(2026, 1, 1, 12, 0, 0)


def make_event(seconds: float, src="198.51.100.7", dst="10.0.0.5", port=22,
               etype="connection", user=None, nbytes=None, line=0) -> ids.LogEvent:
    return ids.LogEvent(
        timestamp=BASE + timedelta(seconds=seconds),
        src_ip=src,
        dst_ip=dst,
        dst_port=port,
        protocol="TCP",
        event_type=etype,
        line_number=line,
        username=user,
        bytes=nbytes,
    )


@pytest.fixture
def write_csv(tmp_path):
    """Write CSV text to a temp file and return its path."""

    def _write(text: str, name: str = "log.csv") -> str:
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    return _write


@pytest.fixture
def sample(request):
    def _path(name: str) -> str:
        return os.path.join(SAMPLE_DIR, name)

    return _path
