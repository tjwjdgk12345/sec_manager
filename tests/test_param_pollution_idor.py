"""파라미터 오염(HPP) 쓰기 IDOR 탐지기 테스트 — 오프라인(가짜 서버, 네트워크 없음).

가짜 서버가 Juice Shop basketItems 동작을 모사: rawBody 에서 BasketId 를 순서대로 모아
**첫 값으로 소유권 검사 / 끝 값으로 삽입**. 확정은 대조군 거부 + 익스플로잇 수락 +
리드백 차등 3신호가 모두 설 때만(0-FP).

단독 실행:  python tests/test_param_pollution_idor.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.core.finding import VULN_IDOR  # noqa: E402
from src.detectors.param_pollution_idor import (  # noqa: E402
    ParamPollutionIDORDetector, ParamPollutionIDORTarget)
from src.recon.write_surface import build_param_pollution_targets  # noqa: E402

A_BID, B_BID = 6, 7


class _FakeJuice(ParamPollutionIDORDetector):
    """basketItems.ts 모사: 첫 BasketId 로 검사(user.bid=A), 끝 BasketId 로 삽입.

    check_first/use_last 를 끄면(둘 다 첫 값) '안 취약한 서버'가 된다(음성 대조).
    no_ownership_check=True 면 피해자 단독도 수락(대조군 거부 안 됨).
    """

    def __init__(self, *, check_first=True, use_last=True, no_ownership_check=False):
        super().__init__()
        self.baskets = {A_BID: [99], B_BID: [99]}   # 기존 공통 상품 99
        self.check_first = check_first
        self.use_last = use_last
        self.no_ownership_check = no_ownership_check
        self.next_id = 1000
        self.deleted: list = []

    def _ids(self, raw, key):
        return [int(x) for x in re.findall(rf'"{key}"\s*:\s*(\d+)', raw)]

    def _post_raw(self, url, raw, headers):
        basket_ids = self._ids(raw, "BasketId")
        product_ids = self._ids(raw, "ProductId")
        if not basket_ids or not product_ids:
            return 400, None
        check_id = basket_ids[0] if self.check_first else basket_ids[-1]
        if not self.no_ownership_check and check_id != A_BID:
            return 401, {"error": "Invalid BasketId"}
        target_basket = basket_ids[-1] if self.use_last else basket_ids[0]
        pid = product_ids[-1]
        self.baskets.setdefault(target_basket, []).append(pid)
        self.next_id += 1
        return 200, {"status": "success",
                     "data": {"id": self.next_id, "BasketId": target_basket, "ProductId": pid}}

    def _read(self, url, headers):
        bid = int(url.rstrip("/").split("/")[-1])
        prods = [{"id": p} for p in self.baskets.get(bid, [])]
        return 200, {"status": "success", "data": {"id": bid, "Products": prods}}

    def _delete(self, url, headers):
        self.deleted.append(url)
        return 200


def _target():
    return ParamPollutionIDORTarget(
        write_url="http://t/api/BasketItems", pollute_param="BasketId",
        attacker_value=str(A_BID), victim_value=str(B_BID),
        body_fields={"ProductId": 1, "quantity": 1},
        attacker_headers={"Authorization": "Bearer A"},
        verify_url=f"http://t/rest/basket/{B_BID}", verify_headers={"Authorization": "Bearer B"},
        match_value_field="ProductId", item_id_field="id",
        delete_url_template="http://t/api/BasketItems/{id}")


def test_confirms_pollution_idor():
    det = _FakeJuice()
    out = det.run(None, _target())
    assert len(out) == 1 and out[0].vuln_type == VULN_IDOR, out
    assert out[0].signal == "param-pollution-idor"
    d = out[0].evidence.detail
    assert d["verify_after"] == d["verify_before"] + 1, d   # 피해자 바스켓에 +1
    assert 1 in det.baskets[B_BID]                           # 실제로 피해자(7) 바스켓에 상품1 추가


def test_cleanup_deletes_added_item():
    det = _FakeJuice()
    det.run(None, _target())
    assert det.deleted, "추가 레코드를 정리(DELETE)해야 함"


class _SweepJuice(_FakeJuice):
    """리드백 URL이 '피해자 바스켓'일 때만 실제 내용을 주고, 다른 후보엔 무관 데이터."""
    def _read(self, url, headers):
        if url == f"http://t/rest/basket/{B_BID}":
            return super()._read(url, headers)
        return 200, {"data": []}          # 다른 후보 조회엔 우리 상품이 안 나타남


def test_confirms_via_sweep_without_single_verify():
    # verify_url 없음, verify_urls(후보 전수)만 → 쓴 상품이 '어느 조회'에 새로 나타나나 역추적
    det = _SweepJuice()
    t = _target()
    t.verify_url = None
    t.verify_urls = ["http://t/api/Users", f"http://t/rest/basket/{B_BID}",
                     "http://t/rest/feedback"]
    out = det.run(None, t)
    assert len(out) == 1 and out[0].signal == "param-pollution-idor", out
    assert out[0].evidence.detail["verify_after"] == out[0].evidence.detail["verify_before"] + 1


def test_sweep_no_match_no_finding():
    # 후보 어디에도 안 나타나면(피해자 바스켓 URL이 후보에 없음) 확정 불가 → 미탐(0-FP)
    det = _SweepJuice()
    t = _target(); t.verify_url = None
    t.verify_urls = ["http://t/api/Users", "http://t/rest/feedback"]   # 피해자 바스켓 없음
    assert det.run(None, t) == []


class _DeadProductJuice(_FakeJuice):
    """특정 ProductId(=58)는 '삭제된 상품'이라 add 시 500. 유효 상품(1)만 작동."""
    def _post_raw(self, url, raw, headers):
        pids = self._ids(raw, "ProductId")
        if pids and pids[-1] == 58:
            return 500, None            # 죽은 상품 → 서버 오류
        return super()._post_raw(url, raw, headers)


def test_repair_dead_reference_then_confirm():
    # 관측 본문이 죽은 상품(58)이어도 참조값 복구(→1)로 확정
    det = _DeadProductJuice()
    t = _target(); t.body_fields = {"ProductId": 58, "quantity": 1}
    out = det.run(None, t)
    assert len(out) == 1 and out[0].signal == "param-pollution-idor", out
    assert t.body_fields["ProductId"] == 1       # 유효 값으로 복구됨


def test_repair_fails_when_self_write_impossible():
    # 어떤 참조값으로도 자기 쓰기가 안 되면(서버가 다 거부) 확정 불가 → 미탐(0-FP)
    class _AllReject(_FakeJuice):
        def _post_raw(self, url, raw, headers):
            return 500, None
    assert _AllReject().run(None, _target()) == []


def test_no_finding_when_control_not_rejected():
    # 소유권 검사가 아예 없으면(피해자 단독도 수락) 이 '오염 우회'로 특정 못 함 → 미탐(0-FP)
    det = _FakeJuice(no_ownership_check=True)
    assert det.run(None, _target()) == []


def test_no_finding_when_not_vulnerable_use_first():
    # 검사=첫, 사용=첫(둘 다 첫 값) 서버는 안 취약 → 피해자 바스켓 불변 → 미탐
    det = _FakeJuice(use_last=False)
    out = det.run(None, _target())
    assert out == [], out
    assert 1 not in det.baskets[B_BID]        # 피해자 바스켓에 안 들어감


def test_same_value_noop():
    t = _target()
    t.victim_value = t.attacker_value
    assert _FakeJuice().run(None, t) == []


def test_exploit_raw_body_has_duplicate_keys_in_order():
    det = ParamPollutionIDORDetector()
    raw = det._raw_body(_target(), victim_only=False)
    idxs = [m.start() for m in re.finditer(r'"BasketId"', raw)]
    assert len(idxs) == 2, raw                                  # 중복 키 2회
    first = int(re.findall(r'"BasketId"\s*:\s*(\d+)', raw)[0])
    last = int(re.findall(r'"BasketId"\s*:\s*(\d+)', raw)[-1])
    assert first == A_BID and last == B_BID, raw                # 첫=내것, 끝=피해자
    ctl = det._raw_body(_target(), victim_only=True)
    assert len(re.findall(r'"BasketId"', ctl)) == 1             # 대조군은 단독


# ---- 빌더(recon 프로파일 → 대상) 테스트 ----

class _AC:
    def __init__(self, oid, tok):
        self.owned_id = oid
        self.headers = {"Authorization": f"Bearer {tok}"}


class _IP2:
    def __init__(self, kind, location, method="GET", param="id", body_example=None):
        self.kind = kind
        self.location = location
        self.method = method
        self.param = param
        self.body_example = body_example or {}


class _Prof:
    def __init__(self, ips):
        self.input_points = ips


def test_builder_constructs_basket_target():
    prof = _Prof([
        _IP2("json_body", "/api/BasketItems", "POST", "BasketId",
             {"BasketId": 6, "ProductId": 1, "quantity": 1}),
        _IP2("path_id", "/rest/basket/{id}"),
    ])
    ts = build_param_pollution_targets(prof, "http://t", [_AC("6", "A"), _AC("7", "B")])
    assert len(ts) == 1, ts
    t = ts[0]
    assert t.pollute_param == "BasketId" and t.attacker_value == "6" and t.victim_value == "7"
    assert t.write_url == "http://t/api/BasketItems"
    assert t.verify_url == "http://t/rest/basket/7"                 # 피해자 자원 조회로 짝
    assert "BasketId" not in t.body_fields and t.body_fields.get("ProductId") == 1
    assert t.match_value_field == "ProductId"


def test_builder_read_inference_without_observed_create():
    # create POST 를 한 번도 관측 못 해도(UI 상태로 수량 PUT 만 보임) 항목 조회 흔적
    # (/api/BasketItems/{id})만 있으면 (C) 읽기-추론이 기존 레코드에서 본문을 복원한다.
    prof = _Prof([
        _IP2("path_id", "/api/BasketItems/{id}"),
        _IP2("path_id", "/rest/basket/{id}"),
    ])
    sample = {"id": 42, "BasketId": 6, "ProductId": 4, "quantity": 2,
              "createdAt": "x", "updatedAt": "y"}

    def fake_get(url, headers):
        if url.rstrip("/").endswith("/api/BasketItems"):   # 컬렉션 목록 GET
            return 200, [sample]
        return 404, None

    ts = build_param_pollution_targets(prof, "http://t", [_AC("6", "A"), _AC("7", "B")],
                                       get_fn=fake_get)
    assert len(ts) == 1, ts
    t = ts[0]
    assert t.write_url == "http://t/api/BasketItems"
    assert t.pollute_param == "BasketId" and t.attacker_value == "6" and t.victim_value == "7"
    # PK·타임스탬프·소유참조는 본문에서 제외, 필수 스칼라만 복원
    assert "BasketId" not in t.body_fields and "id" not in t.body_fields
    assert "createdAt" not in t.body_fields and "updatedAt" not in t.body_fields
    assert t.body_fields.get("ProductId") == 4 and t.body_fields.get("quantity") == 2
    assert t.match_value_field == "ProductId"


def test_builder_read_inference_item_fallback():
    # 컬렉션 목록 GET 이 안 되면 구체 항목 GET(/api/BasketItems/{n}) 으로 폴백해 형태를 얻는다.
    prof = _Prof([_IP2("path_id", "/api/BasketItems/{id}"),
                  _IP2("path_id", "/rest/basket/{id}")])

    def fake_get(url, headers):
        if re.search(r"/api/BasketItems/\d+$", url):
            return 200, {"data": {"id": 1, "BasketId": 6, "ProductId": 9, "quantity": 1}}
        return 500, None

    ts = build_param_pollution_targets(prof, "http://t", [_AC("6", "A"), _AC("7", "B")],
                                       get_fn=fake_get)
    assert len(ts) == 1 and ts[0].pollute_param == "BasketId", ts
    assert ts[0].body_fields.get("ProductId") == 9


def test_builder_read_inference_skips_when_no_owner_field():
    # 레코드에 소유-참조 필드가 없으면(평범한 값 컬렉션) 만들지 않는다(과대제안 억제).
    prof = _Prof([_IP2("path_id", "/api/Quantitys/{id}"),
                  _IP2("path_id", "/rest/basket/{id}")])

    def fake_get(url, headers):
        if url.rstrip("/").endswith("/api/Quantitys"):
            return 200, [{"id": 1, "quantity": 3, "label": "x"}]
        return 404, None

    assert build_param_pollution_targets(prof, "http://t", [_AC("6", "A"), _AC("7", "B")],
                                         get_fn=fake_get) == []


def test_builder_skips_without_read_endpoint():
    # 조회(/x/{id}) 없으면 리드백 불가 → 0-FP 확정 불가 → 대상 안 만듦
    prof = _Prof([_IP2("json_body", "/api/BasketItems", "POST", "BasketId",
                       {"BasketId": 6, "ProductId": 1})])
    assert build_param_pollution_targets(prof, "http://t", [_AC("6", "A"), _AC("7", "B")]) == []


def test_builder_needs_two_accounts():
    prof = _Prof([_IP2("json_body", "/api/BasketItems", "POST", "BasketId", {}),
                  _IP2("path_id", "/rest/basket/{id}")])
    assert build_param_pollution_targets(prof, "http://t", [_AC("6", "A")]) == []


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
