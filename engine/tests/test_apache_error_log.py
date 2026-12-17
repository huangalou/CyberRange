"""Apache httpd 2.4 error log:未設 ErrorLogFormat 時的預設格式,寫檔與 ErrorLog syslog 兩種輸出。

欄位排列對照 server/log.c 的 do_errorlog_default():寫檔時開頭是帶微秒的時間,
走 syslog 時省略時間;接著是 [模組:等級]、[pid N](執行緒 MPM 多 :tid N),
request 類訊息再加 [client 位址:埠],最後是 AHnnnnn 開頭的訊息本文。
"""
from __future__ import annotations

import re

import pytest

from cyberrange import find_spec, load_spec, render_one

FILE = load_spec(find_spec("apache", "httpd", "2.4", "error"))
SYSLOG = load_spec(find_spec("apache", "httpd", "2.4", "error.syslog"))
LOGGER = load_spec(find_spec("apache", "httpd", "2.4", "error.logger"))

FILE_RE = re.compile(
    r"\[(?P<ts>\w{3} \w{3} \d{2} \d{2}:\d{2}:\d{2}\.\d{6} \d{4})\] "
    r"\[(?P<module>[a-z_]+):(?P<level>[a-z]+)\] "
    r"\[pid (?P<pid>\d+)(?::tid (?P<tid>\d+))?\] (?P<rest>.*)"
)
SYSLOG_RE = re.compile(
    r"<(?P<pri>\d+)>(?P<ts>\w{3} \d{2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) "
    r"(?P<tag>[^\[\s]+)\[(?P<hpid>\d+)\]: "
    r"\[(?P<module>[a-z_]+):(?P<level>[a-z]+)\] "
    r"\[pid (?P<pid>\d+)(?::tid (?P<tid>\d+))?\] (?P<rest>.*)"
)

# ErrorLog "| /usr/bin/logger -t apache_error_log":Apache 照寫檔格式寫進管線,
# logger 不帶 -i 就不加 PID,預設 user.notice
LOGGER_RE = re.compile(
    r"<(?P<pri>\d+)>(?P<hts>\w{3} \d{2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) "
    r"(?P<tag>[^\s:\[]+): (?P<line>.*)"
)

# x86_64 / aarch64 Linux 的訊號編號
SIGNUM = {"SIGILL": 4, "SIGABRT": 6, "SIGBUS": 7, "SIGFPE": 8, "SIGSEGV": 11}
# APR 自己的對照表(編譯時沒有 sys_siglist 宣告,glibc 2.32 起)與 glibc 的 sys_siglist
APR_BUILTIN = {"SIGILL": "Illegal instruction", "SIGABRT": "Abort", "SIGBUS": "Bus error",
               "SIGFPE": "Arithmetic exception", "SIGSEGV": "Segmentation fault"}
SYS_SIGLIST = {"SIGILL": "Illegal instruction", "SIGABRT": "Aborted", "SIGBUS": "Bus error",
               "SIGFPE": "Floating point exception", "SIGSEGV": "Segmentation fault"}

REDIRECT_MSG = (
    "AH00124: Request exceeded the limit of 10 internal redirects due to probable "
    "configuration error. Use 'LimitInternalRecursion' to increase the limit if "
    "necessary. Use 'LogLevel debug' to get a backtrace."
)


def _file(params: dict | None = None) -> re.Match:
    line = render_one(FILE, params)
    m = FILE_RE.fullmatch(line)
    assert m, line
    return m


def _syslog(params: dict | None = None) -> re.Match:
    line = render_one(SYSLOG, params)
    m = SYSLOG_RE.fullmatch(line)
    assert m, line
    return m


@pytest.mark.parametrize("spec", [FILE, SYSLOG], ids=["file", "syslog"])
def test_every_kind_renders_the_default_layout(spec) -> None:
    rx = FILE_RE if spec is FILE else SYSLOG_RE
    for _ in range(300):
        line = render_one(spec)
        assert rx.fullmatch(line), line
        assert "\n" not in line


def test_crash_is_ah00052_at_core_notice() -> None:
    for _ in range(60):
        m = _file({"kind": "child_crash"})
        assert (m["module"], m["level"]) == ("core", "notice")
        r = re.fullmatch(r"AH00052: child pid (\d+) exit signal (.+) \((\d+)\)", m["rest"])
        assert r, m["rest"]
        assert r[1] != m["pid"], "the parent logs the child's exit, so the pids differ"


def test_coredump_variant_is_ah00051_with_directory() -> None:
    m = _file({"kind": "child_crash_core", "coredump_dir": "/etc/httpd"})
    assert (m["module"], m["level"]) == ("core", "notice")
    assert re.fullmatch(
        r"AH00051: child pid \d+ exit signal .+ \(\d+\), possible coredump in /etc/httpd",
        m["rest"],
    ), m["rest"]


@pytest.mark.parametrize(("table", "names"), [("apr_builtin", APR_BUILTIN), ("sys_siglist", SYS_SIGLIST)])
@pytest.mark.parametrize("sig", sorted(SIGNUM))
def test_signal_text_follows_the_apr_build(table: str, names: dict, sig: str) -> None:
    m = _file({"kind": "child_crash", "signal": sig, "signal_names": table})
    assert m["rest"].endswith(f" exit signal {names[sig]} ({SIGNUM[sig]})"), m["rest"]


def test_default_signal_names_are_the_apr_builtin_table() -> None:
    m = _file({"kind": "child_crash", "signal": "SIGABRT"})
    assert m["rest"].endswith(" exit signal Abort (6)"), m["rest"]


def test_unknown_signal_table_is_rejected() -> None:
    with pytest.raises(ValueError):
        render_one(FILE, {"signal_names": "glibc"})


def test_prefork_has_no_thread_id_and_names_its_mpm() -> None:
    m = _file({"mpm": "prefork", "kind": "resuming"})
    assert m["tid"] is None
    assert (m["module"], m["level"]) == ("mpm_prefork", "notice")
    assert m["rest"] == "AH00163: Apache/2.4.72 (Unix) configured -- resuming normal operations"
    m = _file({"mpm": "prefork", "kind": "sigterm"})
    assert (m["module"], m["rest"]) == ("mpm_prefork", "AH00169: caught SIGTERM, shutting down")


def test_event_mpm_adds_thread_id_and_uses_its_own_tags() -> None:
    m = _file({"mpm": "event", "kind": "resuming"})
    assert m["tid"] is not None
    assert m["module"] == "mpm_event"
    assert m["rest"].startswith("AH00489: ")
    m = _file({"mpm": "event", "kind": "sigterm"})
    assert m["rest"] == "AH00491: caught SIGTERM, shutting down"


def test_command_line_notice() -> None:
    m = _file({"kind": "command_line", "command_line": "/usr/sbin/httpd -D FOREGROUND"})
    assert (m["module"], m["level"]) == ("core", "notice")
    assert m["rest"] == "AH00094: Command line: '/usr/sbin/httpd -D FOREGROUND'"


def test_redirect_limit_is_a_request_error_with_client() -> None:
    m = _file({"kind": "redirect_limit", "client_pool": "198.51.100.7"})
    assert (m["module"], m["level"]) == ("core", "error")
    r = re.fullmatch(r"\[client 198\.51\.100\.7:(\d+)\] (.*)", m["rest"])
    assert r, m["rest"]
    assert 1024 <= int(r[1]) <= 65535
    assert r[2] == REDIRECT_MSG


def test_file_timestamp_follows_tz() -> None:
    from datetime import datetime, timezone

    at = datetime(2026, 12, 7, 15, 32, 3, 123456, tzinfo=timezone.utc)
    line = render_one(FILE, {"tz": "+0800", "kind": "child_crash"}, at=at)
    assert line.startswith("[Mon Dec 07 23:32:03.123456 2026] "), line


def test_syslog_omits_the_timestamp_and_sets_pri_from_level() -> None:
    m = _syslog({"kind": "child_crash"})
    assert not m["rest"].startswith("[")
    assert int(m["pri"]) == 23 * 8 + 5  # local7.notice
    m = _syslog({"kind": "redirect_limit"})
    assert int(m["pri"]) == 23 * 8 + 3  # local7.err
    m = _syslog({"kind": "child_crash", "facility": 22})
    assert int(m["pri"]) == 22 * 8 + 5


def test_syslog_header_pid_is_the_logging_process() -> None:
    for kind in ("child_crash", "redirect_limit", "resuming"):
        m = _syslog({"kind": kind})
        assert m["hpid"] == m["pid"], kind


def test_parent_logged_lines_keep_one_pid_and_thread() -> None:
    for spec, rx in ((FILE, FILE_RE), (SYSLOG, SYSLOG_RE)):
        seen = set()
        for kind in ("child_crash", "child_crash_core", "command_line", "resuming", "sigterm"):
            for _ in range(10):
                m = rx.fullmatch(render_one(spec, {"kind": kind, "mpm": "event"}))
                seen.add((m["pid"], m["tid"]))
        assert len(seen) == 1, seen
    m = _file({"kind": "child_crash", "parent_pid": 777, "mpm": "prefork"})
    assert (m["pid"], m["tid"]) == ("777", None)


def test_request_errors_come_from_varying_workers() -> None:
    pids = {_file({"kind": "redirect_limit"})["pid"] for _ in range(30)}
    assert len(pids) > 1


def test_syslog_tag_and_host_can_be_pinned() -> None:
    m = _syslog({"tag": "apache2", "hostname": "web-02"})
    assert (m["tag"], m["host"]) == ("apache2", "web-02")


def test_syslog_and_file_share_the_message_text() -> None:
    params = {"kind": "child_crash", "signal": "SIGSEGV", "child_pid": 5101}
    assert _file(params)["rest"] == _syslog(params)["rest"] == (
        "AH00052: child pid 5101 exit signal Segmentation fault (11)")


def test_default_mix_emits_crashes_and_lifecycle_messages() -> None:
    tags = {re.search(r"AH\d{5}", render_one(FILE))[0] for _ in range(400)}
    assert {"AH00052", "AH00051", "AH00124", "AH00094"} <= tags


def _logger(params: dict | None = None) -> tuple[re.Match, re.Match]:
    line = render_one(LOGGER, params)
    outer = LOGGER_RE.fullmatch(line)
    assert outer, line
    inner = FILE_RE.fullmatch(outer["line"])
    assert inner, outer["line"]
    return outer, inner


def test_logger_pipe_every_kind_wraps_the_file_layout() -> None:
    for _ in range(300):
        _logger()


def test_logger_pipe_uses_the_documented_tag_without_pid() -> None:
    outer, _ = _logger({"kind": "child_crash"})
    assert outer["tag"] == "apache_error_log"
    assert "[" not in outer["tag"]


def test_logger_pipe_priority_is_fixed_user_notice_by_default() -> None:
    for kind in ("child_crash", "redirect_limit"):
        outer, inner = _logger({"kind": kind})
        assert int(outer["pri"]) == 1 * 8 + 5, kind  # logger 預設 user.notice,不看 Apache 的等級
    outer, _ = _logger({"pri": 158})  # 原廠手冊的範例 -p local3.info
    assert outer["pri"] == "158"


def test_logger_pipe_carries_the_same_message_as_the_file() -> None:
    params = {"kind": "child_crash", "signal": "SIGFPE", "child_pid": 5202, "mpm": "prefork"}
    _, inner = _logger(params)
    assert inner["rest"] == _file(params)["rest"] == (
        "AH00052: child pid 5202 exit signal Arithmetic exception (8)")
    assert inner["tid"] is None


def test_logger_pipe_host_and_tag_can_be_pinned() -> None:
    outer, _ = _logger({"hostname": "web-03", "tag": "apache_error_log_vh1"})
    assert (outer["host"], outer["tag"]) == ("web-03", "apache_error_log_vh1")
