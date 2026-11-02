"""쓰기 표면 배선 테스트 (오프라인).

- write_surface: 정찰 프로파일(json_body 소유자필드) + 2계정 → BodyIDORTarget 자동 생성,
  spec → create/update·저장형 XSS 대상 생성
- 오케스트레이터: write-phase 가 저장형 XSS·본문 IDOR 탐지기를 대상 목록으로 디스패치
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent.orchestrator import ScanOrchestrator  # noqa: E402
from src.core.finding import VULN_IDOR, VULN_XSS, Evidence, Finding  # noqa: E402
from src.recon.write_surface import (  # noqa: E402
    BodyIDORSpec, StoredXSSSpec, build_body_idor_targets, build_stored_xss_targets)


class _IP:
    def __init__(self, kind, method, location, body_example=None):
        self.kind = kind
        self.method = method
        self.location = location
        self.param = ""
        self.body_example = body_example
        self.source = "x"
        self.vuln_hint = []


class _Prof:
    def __init__(self, ips):
        self.input_points = ips


class _Auth:
    def __init__(self, email, owned_id):
        self.email = email
        self.token = "t"
        self.owned_id = owned_id
        self.headers = {"Authorization": f"Bearer {owned_id}"}


def _auth2():
    return [_Auth("a@x", "10"), _Auth("b@x", "20")]


# ---------- write_surface: body IDOR 자동 ----------

def test_body_idor_auto_from_json_body_owner_field():
    prof = _Prof([_IP("json_body", "POST", "/api/Feedbacks",
                      body_example={"comment": "hi", "rating": 1, "UserId": 0})])
    ts = build_body_idor_targets(prof, "http://x", _auth2())
    auto = [t for t in ts if t.owner_field == "UserId"]
    assert auto, "소유자 필드 UserId 로 자동 대상 생성 실패"
    t = auto[0]
    assert t.mode == "create" and t.attacker_id == "10" and t.victim_id == "20"
    assert "UserId" not in t.body_template and t.body_template.get("comment") == "hi"
    assert t.marker_field == "comment"
    assert t.write_url == "http://x/api/Feedbacks"


def test_body_idor_ignores_non_owner_fields():
    prof = _Prof([_IP("json_body", "POST", "/api/x", body_example={"comment": "x", "rating": 1})])
    ts = build_body_idor_targets(prof, "http://x", _auth2())
    assert ts == []


def test_body_idor_auto_requires_two_accounts():
    prof = _Prof([_IP("json_body", "POST", "/api/Feedbacks",
                      body_example={"comment": "hi", "UserId": 0})])
    assert build_body_idor_targets(prof, "http://x", [_Auth("a@x", "10")]) == []


def test_body_idor_spec_update_forged_review():
    spec = BodyIDORSpec(
        write_path="/rest/products/reviews", owner_field="author", mode="update",
        method="PATCH", owner_from="email", object_id_field="id", content_field="message",
        read_id_field="_id", read_owner_field="author",
        verify_path="/rest/products/1/reviews", victim_object_id="REV1")
    ts = build_body_idor_targets(_Prof([]), "http://x", _auth2(), specs=[spec])
    assert len(ts) == 1
    t = ts[0]
    assert t.mode == "update" and t.object_id == "REV1" and t.content_field == "message"
    assert t.attacker_id == "a@x" and t.victim_id == "b@x"   # owner_from=email
    assert t.verify_url == "http://x/rest/products/1/reviews"
    assert t.read_owner_field == "author"


# ---------- write_surface: stored XSS spec ----------

def test_stored_xss_spec_builds_views():
    spec = StoredXSSSpec(write_path="/api/comment", write_param="text",
                         view_paths=["/comments", "/comments2"])
    ts = build_stored_xss_targets(_Prof([]), "http://x", specs=[spec])
    assert len(ts) == 1
    t = ts[0]
    assert t.write_url == "http://x/api/comment" and t.write_param == "text"
    assert t.views() == ["http://x/comments", "http://x/comments2"]


# ---------- 오케스트레이터 write-phase 디스패치 ----------

def _finding(vt, sig):
    return Finding(vuln_type=vt, location={"url": "u", "method": "POST", "param": "p"},
                   signal=sig, confidence=0.9, evidence=Evidence(request="r"))


class _FakeStored:
    def __init__(self):
        self.calls = 0
    def run(self, session, target):
        self.calls += 1
        return [_finding(VULN_XSS, "stored-executed")]


class _FakeBody:
    def __init__(self):
        self.calls = 0
    def run(self, session, target):
        self.calls += 1
        # 첫 대상만 취약, 나머지는 미탐
        return [_finding(VULN_IDOR, "body-idor-verified")] if self.calls == 1 else []


class _Tgt:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def test_orchestrator_write_phase_dispatches():
    fs, fb = _FakeStored(), _FakeBody()
    st = [_Tgt(write_url="http://x/w", view_url="http://x/v")]
    bt = [_Tgt(mode="update", write_url="http://x/r", owner_field="author"),
          _Tgt(mode="create", write_url="http://x/f", owner_field="UserId")]
    orch = ScanOrchestrator(detectors={}, stored_xss_detector=fs, body_idor_detector=fb,
                            stored_xss_targets=st, body_idor_targets=bt, verbose=False)
    report = orch.run(None, _Prof([]), "http://x")
    assert fs.calls == 1 and fb.calls == 2
    sigs = {f.signal for f in report.findings}
    assert "stored-executed" in sigs and "body-idor-verified" in sigs
    assert report.scans_run == 3   # stored 1 + body 2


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
