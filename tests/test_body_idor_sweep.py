"""R10 enabler 테스트 — 리드백 후보 전수 스윕(id/마커 출현 역추적) + 데이터기반 owner 탐지.

오프라인(가짜 서버/프로파일). 엔드포인트 쌍 하드코딩 없이 '쓴 마커가 어느 피해자 조회에
나타나는가'로 verify 를 역추적함을 검증. 데이터기반 owner = 값==공격자 owned_id 필드.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detectors.body_idor import BodyIDORDetector, BodyIDORTarget  # noqa: E402
from src.recon.write_surface import build_body_idor_targets, victim_read_urls  # noqa: E402

ATT = "10"
VIC = "20"


class _SweepServer:
    """위조 쓰기를 신뢰(vuln)/교정(safe)하고, 저장 레코드는 '한 특정 조회 URL'에서만 보인다."""

    def __init__(self, right_url, *, trust):
        self.right_url = right_url
        self.trust = trust
        self.records = []

    def write(self, body):
        stored = body.get("UserId") if self.trust else ATT
        rec = dict(body); rec["UserId"] = stored
        self.records.append(rec)
        return 201, {"status": "success", "data": dict(body)}, ""

    def read(self, url):
        if url == self.right_url:
            return 200, {"data": list(self.records)}, ""
        return 200, {"data": []}, ""   # 다른 조회엔 안 나타남


class _SweepDet(BodyIDORDetector):
    def __init__(self, srv):
        super().__init__(); self._srv = srv

    def _send(self, method, url, body, cookies, headers):
        return self._srv.write(body)

    def _read(self, url, cookies, headers):
        return self._srv.read(url)


def _tgt(**kw):
    base = dict(write_url="http://x/api/Feedbacks", owner_field="UserId",
                attacker_id=ATT, victim_id=VIC, body_template={"comment": "hi"},
                method="POST", marker_field="comment", read_owner_field="UserId")
    base.update(kw); return BodyIDORTarget(**base)


def test_sweep_finds_right_readback():
    # 3개 후보 중 '진짜' 조회에서만 마커 레코드가 보임 → 스윕이 역추적해 verified
    right = "http://x/api/Feedbacks"
    srv = _SweepServer(right, trust=True)
    out = _SweepDet(srv).run(None, _tgt(verify_urls=[
        "http://x/api/Users", "http://x/rest/basket", right]))
    assert out and out[0].signal == "body-idor-verified"
    assert str(out[0].evidence.detail["stored_owner"]) == VIC


def test_sweep_safe_when_coerced():
    # 진짜 조회에서 레코드가 attacker 소유로 교정됨 → 음성(0-FP)
    right = "http://x/api/Feedbacks"
    srv = _SweepServer(right, trust=False)
    out = _SweepDet(srv).run(None, _tgt(verify_urls=["http://x/api/Users", right]))
    assert out == []


def test_sweep_none_match_no_finding():
    # 어느 후보에도 마커 레코드 없음 → 확정 불가(echo 로 안 떨어짐)
    srv = _SweepServer("http://x/never", trust=True)
    out = _SweepDet(srv).run(None, _tgt(verify_urls=["http://x/a", "http://x/b"]))
    assert out == []


# ---------- 데이터기반 owner 탐지 (write_surface) ----------

class _Net:
    def __init__(self, eps): self._eps = eps
    def api_endpoints(self): return self._eps


class _Prof:
    def __init__(self, ips, eps): self.input_points = ips; self.network = _Net(eps)


class _IP:
    def __init__(self, kind, method, location, param="", body_example=None):
        self.kind = kind; self.method = method; self.location = location
        self.param = param; self.body_example = body_example or {}


class _Ctx:
    def __init__(self, oid, hdr=None): self.owned_id = oid; self.headers = hdr or {}; self.email = ""


def test_data_driven_owner_detection():
    # 필드명이 owner 관례가 아님('ref')인데 값이 공격자 owned_id(=10) → 소유참조로 역발견
    ip = _IP("json_body", "POST", "/api/Things", "ref",
             {"ref": 10, "comment": "x"})
    prof = _Prof([ip], [{"method": "GET", "path": "/api/Things"}])
    tgts = build_body_idor_targets(prof, "http://h", [_Ctx("10"), _Ctx("20")])
    owner_tgts = [t for t in tgts if t.owner_field == "ref"]
    assert owner_tgts, "값==owned_id 필드를 소유자로 역발견 못함"
    t = owner_tgts[0]
    assert t.victim_id == "20" and t.marker_field == "comment"
    assert t.verify_urls and "http://h/api/Things" in t.verify_urls


def test_speculative_owner_injection_with_readback():
    # 본문에 owner 필드가 '없어도'(comment/rating만) 리드백 소스가 있으면 추정 owner 타깃 생성
    ip = _IP("json_body", "POST", "/api/Feedbacks", "comment", {"comment": "x", "rating": 1})
    prof = _Prof([ip], [{"method": "GET", "path": "/api/Feedbacks"}])
    tgts = build_body_idor_targets(prof, "http://h", [_Ctx("10"), _Ctx("20")])
    spec = [t for t in tgts if t.owner_field in ("UserId", "userId", "user_id", "ownerId", "owner", "AuthorId")]
    assert spec, "추정 owner 타깃 생성 실패"
    t = spec[0]
    assert t.mode == "create" and t.marker_field == "comment"
    assert t.verify_urls and "http://h/api/Feedbacks" in t.verify_urls   # 리드백 스윕 배선


def test_speculative_skipped_without_readback():
    # 리드백 소스(관측 GET)가 없으면 추정 안 함(echo 0.6 FP 방지)
    ip = _IP("json_body", "POST", "/api/x", "comment", {"comment": "x"})
    prof = _Prof([ip], [])      # network.api_endpoints() == [] → sweep 없음
    tgts = build_body_idor_targets(prof, "http://h", [_Ctx("10"), _Ctx("20")])
    assert all(t.owner_field not in ("UserId", "userId", "user_id", "ownerId", "owner", "AuthorId")
               for t in tgts)


def test_victim_read_urls_filters():
    prof = _Prof([], [
        {"method": "GET", "path": "/api/Users"},
        {"method": "POST", "path": "/api/Feedbacks"},     # POST 제외
        {"method": "GET", "path": "/main.js"},            # 정적 제외
        {"method": "GET", "path": "/socket.io/"},         # 소켓 제외
    ])
    urls = victim_read_urls(prof, "http://h")
    assert urls == ["http://h/api/Users"]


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
