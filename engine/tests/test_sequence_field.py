"""sequence 欄位:每筆事件遞增的計數器。

隨機產生的欄位無法保證「前 N 筆兩兩相異」,以相異值計數的偵測要測邊界
(N 筆 fire、N-1 筆不 fire)就需要可預期的序列。計數器跟著載入的 spec 走,
重新載入 spec(每次 CLI 執行、每個 API job)就從頭開始。
"""
from __future__ import annotations

import pytest

from cyberrange import CatalogSpec, render_one


def _spec(**seq_extras: object) -> CatalogSpec:
    return CatalogSpec.model_validate({
        "vendor": "t", "product": "t", "version": "1", "log_type": "t", "format": "custom",
        "fields": [{"name": "n", "type": "sequence", **seq_extras}],
        "template": "n={{n}}",
    })


def test_sequence_counts_up_from_zero_by_default() -> None:
    spec = _spec()
    assert [render_one(spec) for _ in range(4)] == ["n=0", "n=1", "n=2", "n=3"]


def test_sequence_honours_start_and_step() -> None:
    spec = _spec(start=100, step=5)
    assert [render_one(spec) for _ in range(3)] == ["n=100", "n=105", "n=110"]


def test_each_loaded_spec_has_its_own_counter() -> None:
    first, second = _spec(), _spec()
    render_one(first)
    render_one(first)
    assert render_one(second) == "n=0"
    assert render_one(first) == "n=2"


def test_two_sequence_fields_count_independently() -> None:
    spec = CatalogSpec.model_validate({
        "vendor": "t", "product": "t", "version": "1", "log_type": "t", "format": "custom",
        "fields": [{"name": "a", "type": "sequence"}, {"name": "b", "type": "sequence", "start": 10}],
        "template": "{{a}},{{b}}",
    })
    assert [render_one(spec) for _ in range(2)] == ["0,10", "1,11"]


def test_pinning_a_sequence_field_uses_the_pinned_value() -> None:
    spec = _spec()
    assert render_one(spec, {"n": "7"}) == "n=7"


def test_sequence_step_must_not_be_zero() -> None:
    with pytest.raises(ValueError, match="step"):
        render_one(_spec(step=0))
