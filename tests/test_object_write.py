"""객체참조 쓰기 IDOR 자율 발견(object_write) 테스트 — 오프라인(주입 get_fn).

정찰 프로파일에 리뷰 서브컬렉션(`/api/products/{id}/reviews`)이 있을 때, 발견 모듈이
부모 id 를 뽑고 레코드 필드를 추론해 seed-then-forge update 대상을 범용으로 만드는지
결정론 검증한다. 네트워크 없이 가짜 GET 응답을 주입한다.

단독 실행:  python tests/test_object_write.py
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.recon.object_write import discover_object_ref_idor_targets  # noqa: E402
from src.recon.profile import InputPoint  # noqa: E402


@dataclass
class _Auth:
    email: str
    owned_id: str
    headers: dict = field(default_factory=dict)


@dataclass
class _Profile:
    input_points: list


def _profile_with_review_subcoll():
    return _Profile(input_points=[
        InputPoint(kind="path_id", method="GET",
                   location="/api/products/{id}/reviews", param="id", source="js-static"),
        InputPoint(kind="path_id", method="GET",
                   location="/api/products/{id}", param="id", source="js-static"),  # 서브컬렉션 아님
    ])


def _get_fn(url, headers):
    path = urlsplit(url).path
    if path == "/api/products":
        return 200, {"status": "success", "data": [{"id": 1}, {"id": 2}]}
    if path == "/api/products/1/reviews":
        return 200, {"status": "success", "data": [
            {"_id": "r1", "author": "admin@shop.test", "message": "hi", "product": 1}]}
    return 404, None


A = _Auth("a@shop.test", "10", {"Authorization": "Bearer tok-a@shop.test"})
B = _Auth("b@shop.test", "20", {"Authorization": "Bearer tok-b@shop.test"})


def test_discovers_seed_then_forge_target():
    out = discover_object_ref_idor_targets(
        _profile_with_review_subcoll(), "http://h", [A, B], get_fn=_get_fn)
    assert len(out) == 1, [t.write_url for t in out]
    t = out[0]
    assert t.mode == "update"
    assert t.write_url == "http://h/api/products/reviews"        # 평면 형제 = 수정 엔드포인트
    assert t.seed_url == "http://h/api/products/1/reviews"       # 서브컬렉션 = 생성/조회
    assert t.verify_url == "http://h/api/products/1/reviews"
    assert t.content_field == "message"
    assert t.read_id_field == "_id"
    assert t.read_owner_field == "author"
    assert t.object_id_field == "id"
    # 소유자값이 이메일꼴 → 피해자/공격자 식별값은 이메일
    assert t.victim_id == "b@shop.test" and t.attacker_id == "a@shop.test"
    # 생성 본문: 소유자=B, 내용 비움(탐지기가 마커 채움), 형제 필드(product) 유지
    assert t.seed_body_template["author"] == "b@shop.test"
    assert t.seed_body_template["message"] == ""
    assert t.seed_body_template.get("product") == 1
    assert t.seed_headers == B.headers and t.attacker_headers == A.headers


def test_requires_two_accounts():
    assert discover_object_ref_idor_targets(
        _profile_with_review_subcoll(), "http://h", [A], get_fn=_get_fn) == []


def test_no_subcollection_no_target():
    prof = _Profile(input_points=[
        InputPoint(kind="path_id", method="GET", location="/api/products/{id}",
                   param="id", source="js-static")])
    assert discover_object_ref_idor_targets(prof, "http://h", [A, B], get_fn=_get_fn) == []


def test_no_records_no_target():
    # 서브컬렉션은 있으나 기존 레코드가 없으면 필드 추론 불가 → 미탐
    def empty_get(url, headers):
        path = urlsplit(url).path
        if path == "/api/products":
            return 200, {"data": [{"id": 1}]}
        if path == "/api/products/1/reviews":
            return 200, {"data": []}
        return 404, None
    assert discover_object_ref_idor_targets(
        _profile_with_review_subcoll(), "http://h", [A, B], get_fn=empty_get) == []


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in tests:
        try:
            fn(); print(f"  [PASS] {fn.__name__}"); passed += 1
        except AssertionError as e:
            print(f"  [FAIL] {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"  [ERROR] {fn.__name__}: {e}")
    print(f"결과: {passed}/{len(tests)} 통과")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    raise SystemExit(main())
