"""nginx access.combined 的路徑枚舉模式。

預設的路徑是約 20 個固定選項,驗不了「單一來源短時間內請求大量相異路徑」
這類以相異值計數的偵測。path_mode=enumerate 讓路徑改由目錄、檔名、副檔名
組合產生,相異值夠多。
"""
from __future__ import annotations

import re

import pytest

from cyberrange import find_spec, load_spec, render_one

SPEC = load_spec(find_spec("nginx", "access", "1.x", "access.combined"))
REQUEST_RE = re.compile(r'"(?P<method>[A-Z]+) (?P<path>\S+) HTTP/[\d.]+" (?P<status>\d{3}) ')


def _paths(params: dict, count: int) -> list[str]:
    return [REQUEST_RE.search(render_one(SPEC, params)).group("path") for _ in range(count)]


def test_default_mode_keeps_the_fixed_path_choices():
    assert len(set(_paths({}, 400))) <= 20


def test_enumerate_mode_yields_many_distinct_paths():
    paths = _paths({"path_mode": "enumerate"}, 300)
    assert len(set(paths)) >= 150
    assert all(p.startswith("/") and " " not in p for p in paths)


def test_enumerate_mode_combines_with_pinned_source_status_and_user_agent():
    line = render_one(SPEC, {
        "path_mode": "enumerate", "client_pool": "203.0.113.5",
        "status": "404", "user_agent": "artex-enrich/1.0",
    })
    assert line.startswith("203.0.113.5 - ")
    assert REQUEST_RE.search(line).group("status") == "404"
    assert line.endswith('"artex-enrich/1.0"')


def test_pinned_path_wins_over_enumerate_mode():
    assert set(_paths({"path_mode": "enumerate", "path": "/pinned"}, 20)) == {"/pinned"}


def test_unknown_path_mode_is_rejected_instead_of_falling_back_to_normal():
    with pytest.raises(ValueError, match="'path_mode' must be one of .*'enumerate'.*got 'enumrate'"):
        render_one(SPEC, {"path_mode": "enumrate"})


# ── CEF-wrapped sibling:同一個模式,路徑落在 CEF 的 request= ──

CEF_SPEC = load_spec(find_spec("nginx", "access", "1.x", "cef.access"))
CEF_REQUEST_RE = re.compile(r" request=(?P<path>\S+) requestClientApplication=")


def _cef_paths(params: dict, count: int) -> list[str]:
    return [CEF_REQUEST_RE.search(render_one(CEF_SPEC, params)).group("path") for _ in range(count)]


def test_cef_default_mode_keeps_the_fixed_path_choices():
    assert len(set(_cef_paths({}, 400))) <= 20


def test_cef_enumerate_mode_yields_many_distinct_paths_with_pinned_source_and_status():
    params = {"path_mode": "enumerate", "src_pool": "192.0.2.42", "http_status": "404"}
    lines = [render_one(CEF_SPEC, params) for _ in range(300)]
    paths = {CEF_REQUEST_RE.search(line).group("path") for line in lines}
    assert len(paths) >= 150
    assert all("cs1=404 " in line and line.endswith(" src=192.0.2.42") for line in lines)


def test_cef_pinned_url_wins_over_enumerate_mode():
    assert set(_cef_paths({"path_mode": "enumerate", "http_url": "/pinned"}, 20)) == {"/pinned"}


def test_cef_unknown_path_mode_is_rejected():
    with pytest.raises(ValueError, match="'path_mode' must be one of"):
        render_one(CEF_SPEC, {"path_mode": "enumrate"})


# ── sweep:依序走訪組合,不重複;相異值計數的邊界測試用 ──


def _fresh(log_type: str):
    return load_spec(find_spec("nginx", "access", "1.x", log_type))


def test_sweep_mode_never_repeats_a_path_within_the_combination_space():
    spec = _fresh("access.combined")
    paths = [REQUEST_RE.search(render_one(spec, {"path_mode": "sweep"})).group("path") for _ in range(1440)]
    assert len(set(paths)) == 1440


def test_sweep_mode_is_reproducible_across_loads():
    runs = []
    for _ in range(2):
        spec = _fresh("access.combined")
        runs.append([REQUEST_RE.search(render_one(spec, {"path_mode": "sweep"})).group("path") for _ in range(30)])
    assert runs[0] == runs[1]


def test_sweep_mode_starts_with_extensionless_paths_outside_dot_git():
    # 前 220 筆不含副檔名、也不在 /.git/ 底下:只會落在一般的 4xx 規則,
    # 不會被「可疑副檔名」或「敏感路徑探測」類規則分走。
    spec = _fresh("access.combined")
    paths = [REQUEST_RE.search(render_one(spec, {"path_mode": "sweep"})).group("path") for _ in range(220)]
    assert all("." not in p for p in paths)


def test_sweep_mode_wraps_around_after_the_last_combination():
    spec = _fresh("access.combined")
    small = {"path_mode": "sweep", "enum_dirs": ["/"], "enum_names": ["a", "b"], "enum_exts": [""]}
    paths = [REQUEST_RE.search(render_one(spec, small)).group("path") for _ in range(5)]
    assert paths == ["/a", "/b", "/a", "/b", "/a"]


def test_cef_sweep_mode_never_repeats_a_path():
    spec = _fresh("cef.access")
    paths = [CEF_REQUEST_RE.search(render_one(spec, {"path_mode": "sweep"})).group("path") for _ in range(300)]
    assert len(set(paths)) == 300
