"""/generate 在建立 job 之前就驗證 spec 與 params。

錯誤的參數若等到背景執行才失敗,呼叫端拿到的是 202,要再查一次 job 才知道
什麼都沒送出去。
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from cyberrange_api.main import app
from cyberrange_api.store import store

client = TestClient(app)


@pytest.fixture(autouse=True)
def _allow_loopback_sink(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CYBERRANGE_ALLOWED_SINK_SCHEMES", "udp,tcp")
    monkeypatch.setenv("CYBERRANGE_ALLOWED_SINK_HOSTS", "127.0.0.1")


def _payload(**overrides: object) -> dict:
    return {
        "vendor": "nginx",
        "product": "access",
        "version": "1.x",
        "log_type": "access.combined",
        "count": 1,
        "sink": "udp://127.0.0.1:1",
        **overrides,
    }


def test_generate_rejects_param_value_outside_declared_choices() -> None:
    jobs_before = len(store.list())

    r = client.post("/generate", json=_payload(params={"path_mode": "enumrate"}))

    assert r.status_code == 400
    assert "path_mode" in r.json()["detail"]
    assert len(store.list()) == jobs_before


def test_generate_rejects_unknown_param_name() -> None:
    r = client.post("/generate", json=_payload(params={"no_such_param": "x"}))

    assert r.status_code == 400
    assert "no_such_param" in r.json()["detail"]


def test_generate_returns_404_for_unknown_spec() -> None:
    r = client.post("/generate", json=_payload(log_type="no.such.type"))

    assert r.status_code == 404


def test_generate_accepts_valid_enumerate_params() -> None:
    r = client.post(
        "/generate",
        json=_payload(params={"path_mode": "enumerate", "status": "404"}),
    )

    assert r.status_code == 202
