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
