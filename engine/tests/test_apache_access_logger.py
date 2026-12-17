"""Apache httpd 2.4 存取紀錄經 logger 管線送 syslog(access.logger)。

ArcSight 的 Apache HTTP Server Syslog SmartConnector 手冊指定
CustomLog "| /usr/bin/logger -t 'apache_access_log' " combined:
每一行是 combined 格式,外面是 syslog 標頭與不帶 PID 的標籤。
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from cyberrange import find_spec, load_spec, render_one

SPEC = load_spec(find_spec("apache", "httpd", "2.4", "access.logger"))

OUTER = re.compile(
    r"<(?P<pri>\d+)>(?P<hts>\w{3} \d{2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) "
    r"(?P<tag>[^\s:\[]+): (?P<line>.*)"
)
# LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-agent}i\"" combined
COMBINED = re.compile(
    r'(?P<client>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<ts>\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) (?P<proto>HTTP/[\d.]+)" (?P<status>\d{3}) (?P<bytes>\d+|-) '
    r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)


def _render(params: dict | None = None, at: datetime | None = None) -> tuple[re.Match, re.Match]:
    line = render_one(SPEC, params, at=at)
    outer = OUTER.fullmatch(line)
    assert outer, line
    inner = COMBINED.fullmatch(outer["line"])
    assert inner, outer["line"]
    return outer, inner


def test_every_sample_is_a_tagged_combined_line() -> None:
    for _ in range(300):
        outer, _ = _render()
        assert outer["tag"] == "apache_access_log"
        assert int(outer["pri"]) == 13  # logger 預設 user.notice


def test_defaults_use_documentation_addresses_only() -> None:
    for _ in range(200):
        _, inner = _render()
        assert inner["client"].startswith(("192.0.2.", "198.51.100.", "203.0.113."))


def test_request_fields_can_be_pinned() -> None:
    params = {"client_pool": "198.51.100.9", "method": "POST", "path": "/upload.php",
              "status": "400", "hostname": "web-04"}
    outer, inner = _render(params)
    assert outer["host"] == "web-04"
    assert (inner["client"], inner["method"], inner["path"], inner["status"]) == (
        "198.51.100.9", "POST", "/upload.php", "400")


def test_timestamps_follow_tz() -> None:
    at = datetime(2026, 12, 7, 15, 32, 3, tzinfo=timezone.utc)
    outer, inner = _render({"tz": "+0800"}, at=at)
    assert outer["hts"] == "Dec 07 23:32:03"
    assert inner["ts"] == "07/Dec/2026:23:32:03 +0800"


def test_priority_and_tag_can_be_changed() -> None:
    outer, _ = _render({"pri": 158, "tag": "apache_access_log_vh1"})
    assert (outer["pri"], outer["tag"]) == ("158", "apache_access_log_vh1")
