"""본문 소유자-필드 IDOR(mass-assignment) 탐지기 테스트 (오프라인 — 가짜 서버).

가짜 서버로 '서버가 클라이언트 소유자 필드를 신뢰하는지(vuln) / 세션 사용자로
교정하는지(safe)'를 조절해, 탐지기의 결정론 판정을 검증한다.
핵심: 읽기-확인(readback)이 응답 echo 오탐을 구조적으로 억제함을 보인다.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detectors.body_idor import BodyIDORDetector, BodyIDORTarget  # noqa: E402

ATTACKER = "10"
VICTIM = "20"


class _FakeServer:
    """owner_field 를 신뢰(vuln)하거나 세션 사용자로 교정(safe)하는 가짜 저장소."""

    def __init__(self, owner_field, *, trust_client, echo="stored"):
        self.owner_field = owner_field
        self.trust = trust_client
        self.echo = echo            # "stored" | "client" (응답이 저장값/클라값 중 무엇을 반영)
        self.session_user = ATTACKER
        self.records: list[dict] = []

    def write(self, body):
        client_owner = body.get(self.owner_field)
        stored = client_owner if self.trust else self.session_user
        rec = dict(body)
        rec[self.owner_field] = stored
        self.records.append(rec)
        resp = dict(body)
        resp[self.owner_field] = stored if self.echo == "stored" else client_owner
        return 201, {"status": "success", "data": resp}, ""

    def read(self):
        return 200, {"data": list(self.records)}, ""


class _FakeDetector(BodyIDORDetector):
    def __init__(self, server: _FakeServer):
        super().__init__()
        self._srv = server

    def _send(self, method, url, body, cookies, headers):
        return self._srv.write(body)

    def _read(self, url, cookies, headers):
        return self._srv.read()


def _target(**kw):
    base = dict(write_url="http://x/api/Feedbacks", owner_field="UserId",
                attacker_id=ATTACKER, victim_id=VICTIM,
                body_template={"comment": "nice", "rating": 1}, method="POST",
                marker_field="comment")
    base.update(kw)
    return BodyIDORTarget(**base)


def test_verified_vuln_readback():
    srv = _FakeServer("UserId", trust_client=True)
    det = _FakeDetector(srv)
    out = det.run(None, _target(verify_url="http://x/api/Feedbacks"))
    assert out and out[0].signal == "body-idor-verified"
    assert out[0].confidence >= 0.9
    assert str(out[0].evidence.detail["stored_owner"]) == VICTIM


def test_safe_coerced_no_finding():
    # 서버가 세션 사용자(attacker)로 교정 → 읽기확인상 피해자 소유 아님 → 미탐
    srv = _FakeServer("UserId", trust_client=False)
    det = _FakeDetector(srv)
    out = det.run(None, _target(verify_url="http://x/api/Feedbacks"))
    assert out == []


def test_echo_only_vuln_lower_confidence():
    srv = _FakeServer("UserId", trust_client=True)
    det = _FakeDetector(srv)
    out = det.run(None, _target(verify_url=None))   # 읽기확인 없음 → echo 차등
    assert out and out[0].signal == "body-idor-echo"
    assert out[0].confidence < 0.9


def test_echo_only_safe_no_finding():
    srv = _FakeServer("UserId", trust_client=False)
    det = _FakeDetector(srv)
    out = det.run(None, _target(verify_url=None))
    assert out == []


def test_readback_suppresses_echo_false_positive():
    # 응답은 피해자 id 로 보이지만(echo="client") 실제 저장은 교정(safe).
    # 읽기확인이 있으면 저장 사실로 가려 '미탐'이어야 한다(echo 오탐 억제).
    srv = _FakeServer("UserId", trust_client=False, echo="client")
    det = _FakeDetector(srv)
    assert det.run(None, _target(verify_url="http://x/api/Feedbacks")) == []
    # 같은 서버라도 읽기확인이 없으면 echo 만 보고 (약한) 오탐이 날 수 있음 — 대조
    srv2 = _FakeServer("UserId", trust_client=False, echo="client")
    out2 = _FakeDetector(srv2).run(None, _target(verify_url=None))
    assert out2 and out2[0].signal == "body-idor-echo"


def test_same_id_noop():
    srv = _FakeServer("UserId", trust_client=True)
    det = _FakeDetector(srv)
    assert det.run(None, _target(victim_id=ATTACKER, verify_url="http://x/api/Feedbacks")) == []


def test_marker_record_not_found_no_finding():
    # 읽기확인에서 마커 레코드를 못 찾으면 확정 불가 → 미탐(과탐 방지)
    srv = _FakeServer("UserId", trust_client=True)
    det = _FakeDetector(srv)
    # read 가 빈 목록을 주도록 레코드를 비우는 가짜
    det._read = lambda url, c, h: (200, {"data": []}, "")  # type: ignore
    assert det.run(None, _target(verify_url="http://x/api/Feedbacks")) == []


# ---- update(객체참조) 모드 : Forged Review 류 ----
ATTACKER_EMAIL = "a@x"
VICTIM_EMAIL = "b@x"


class _FakeReviewServer:
    """리뷰 저장소. 수정 시 소유자 검사 여부로 vuln/safe 를 조절."""

    def __init__(self, *, check_owner):
        self.check_owner = check_owner
        self.session_user = ATTACKER_EMAIL         # 현재 세션 사용자(=공격자)
        self.reviews = {"REV1": {"_id": "REV1", "author": VICTIM_EMAIL, "message": "orig"}}

    def update(self, body):
        rid = str(body.get("id"))
        rec = self.reviews.get(rid)
        if rec is None:
            return 404, {"error": "not found"}, ""
        if self.check_owner and rec["author"] != self.session_user:
            return 401, {"error": "forbidden"}, ""   # 소유자 검사 통과 못 함
        rec["message"] = body.get("message", rec["message"])
        return 200, {"modified": 1}, ""

    def read(self):
        return 200, {"data": list(self.reviews.values())}, ""


class _FakeUpdateDetector(BodyIDORDetector):
    def __init__(self, server: _FakeReviewServer):
        super().__init__()
        self._srv = server

    def _send(self, method, url, body, cookies, headers):
        return self._srv.update(body)

    def _read(self, url, cookies, headers):
        return self._srv.read()


def _utarget(**kw):
    base = dict(write_url="http://x/rest/products/reviews", owner_field="author",
                attacker_id=ATTACKER_EMAIL, victim_id=VICTIM_EMAIL, method="PATCH",
                mode="update", object_id_field="id", object_id="REV1",
                content_field="message", read_id_field="_id", read_owner_field="author",
                verify_url="http://x/rest/products/1/reviews")
    base.update(kw)
    return BodyIDORTarget(**base)


def test_update_vuln_forged_review():
    srv = _FakeReviewServer(check_owner=False)
    out = _FakeUpdateDetector(srv).run(None, _utarget())
    assert out and out[0].signal == "body-idor-verified"
    assert str(out[0].evidence.detail["stored_owner"]) == VICTIM_EMAIL
    assert out[0].evidence.detail["mode"] == "update"


def test_update_safe_owner_checked():
    srv = _FakeReviewServer(check_owner=True)   # 소유자 검사 → 401
    assert _FakeUpdateDetector(srv).run(None, _utarget()) == []


def test_update_requires_config():
    srv = _FakeReviewServer(check_owner=False)
    # object_id 없고 seed_url 도 없으면 확정 불가 → 미탐
    assert _FakeUpdateDetector(srv).run(None, _utarget(object_id=None)) == []


# ---- seed-then-forge(자율) : object_id 없이 B가 심고 A가 위조 ----
class _FakeSeedServer:
    """리뷰 저장소 — 생성(create)·수정(update)·조회(read). 수정 시 소유자 검사로 vuln/safe."""

    def __init__(self, *, check_owner, create_status=201):
        self.check_owner = check_owner
        self.create_status = create_status
        self.session_user = ATTACKER_EMAIL     # 현재 세션(=공격자 A)
        self.seq = 0
        self.reviews: list[dict] = []

    def create(self, body):
        if self.create_status not in (200, 201):
            return self.create_status, {"error": "no"}, ""
        self.seq += 1
        self.reviews.append({"_id": f"S{self.seq}", "author": body.get("author", ""),
                             "message": body.get("message", "")})
        return 201, {"status": "success"}, ""

    def update(self, body):
        rec = next((r for r in self.reviews if r["_id"] == str(body.get("id"))), None)
        if rec is None:
            return 404, {"error": "nf"}, ""
        if self.check_owner and rec["author"] != self.session_user:
            return 401, {"error": "forbidden"}, ""   # 소유자 검사 통과 못 함
        rec["message"] = body.get("message", rec["message"])
        return 200, {"modified": 1}, ""

    def read(self):
        return 200, {"data": list(self.reviews)}, ""


class _FakeSeedDetector(BodyIDORDetector):
    def __init__(self, server: _FakeSeedServer):
        super().__init__()
        self._srv = server

    def _send(self, method, url, body, cookies, headers):
        # 서브컬렉션(.../{digit}/reviews)=생성, 평면(.../reviews)=수정 으로 분기
        seg = url.rstrip("/").rsplit("/", 2)
        if len(seg) >= 2 and seg[-1] == "reviews" and seg[-2].isdigit():
            return self._srv.create(body)
        return self._srv.update(body)

    def _read(self, url, cookies, headers):
        return self._srv.read()


def _seedtarget(**kw):
    base = dict(write_url="http://x/api/products/reviews", owner_field="author",
                attacker_id=ATTACKER_EMAIL, victim_id=VICTIM_EMAIL, method="PATCH",
                mode="update", object_id_field="id", content_field="message",
                read_id_field="_id", read_owner_field="author",
                verify_url="http://x/api/products/1/reviews",
                seed_url="http://x/api/products/1/reviews", seed_method="POST",
                seed_body_template={"author": VICTIM_EMAIL, "message": ""})
    base.update(kw)
    return BodyIDORTarget(**base)


def test_seed_then_forge_vuln():
    # object_id 없이: B가 리뷰를 심고(create) A가 그 _id 로 수정 → 소유자 검사 없음 → 확정
    srv = _FakeSeedServer(check_owner=False)
    out = _FakeSeedDetector(srv).run(None, _seedtarget())
    assert out and out[0].signal == "body-idor-verified", out
    assert str(out[0].evidence.detail["stored_owner"]) == VICTIM_EMAIL
    assert out[0].evidence.detail["forged_value"] == "S1"   # 우리가 심은 레코드 id


def test_seed_then_forge_safe():
    # 수정이 소유자(세션=A)를 검사 → A는 B가 심은 리뷰를 못 바꿈 → 미탐(오탐 0)
    srv = _FakeSeedServer(check_owner=True)
    assert _FakeSeedDetector(srv).run(None, _seedtarget()) == []


def test_seed_fails_no_finding():
    # 생성이 거부되면(권한/검증) 씨앗 id 확보 불가 → 미탐
    srv = _FakeSeedServer(check_owner=False, create_status=500)
    assert _FakeSeedDetector(srv).run(None, _seedtarget()) == []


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
