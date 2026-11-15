"""본문 소유자-필드 IDOR (mass-assignment) 탐지기 (#2).

기존 IDORDetector 는 URL 의 객체 id 를 바꿔 **남의 객체를 읽는** 수평 IDOR 만 본다.
그러나 Broken Access Control 의 상당수는 **쓰기 요청 본문의 소유자/외래키 필드**
(UserId, BasketId, author 등)를 남의 id 로 바꿔 보내, 서버가 그걸 그대로 신뢰해
'남의 소유로' 레코드를 만들거나 바꾸는 유형이다:
  - Manipulate Basket : POST /api/BasketItems { BasketId: <피해자 바스켓> }
  - Forged Feedback   : POST /api/Feedbacks   { UserId: <피해자> }
  - Forged Review      : PATCH .../reviews      { author/id: <피해자> }

핵심 불변식(결정론 확정) 유지 — 두 단계로 판정한다:
  1. 위조 쓰기: 소유자 필드를 피해자 id 로, 본문엔 고유 마커를 심어 전송(공격자 A 세션)
  2. 읽기-확인(가능하면): 조회 엔드포인트에서 '그 마커 레코드'를 찾아 **소유자가 실제로
     피해자 id 인지** 확인 → 서버가 세션 사용자로 강제 교정(safe)했는지, 클라 값 신뢰
     (vuln)했는지를 응답이 아니라 **저장된 사실**로 가른다.
  읽기-확인 엔드포인트가 없을 때만 응답 echo 차등으로 약한 신호를 낸다(낮은 신뢰도).

읽기-확인이 되면 공개/동일응답·단순 echo 오탐이 구조적으로 걸러진다.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import requests

from ..core.finding import VULN_IDOR, Evidence, Finding
from .base import Detector


@dataclass
class BodyIDORTarget:
    """본문 소유자-필드 IDOR 검사 대상.

    두 shape 를 지원한다:
      - mode="create" : 생성 요청 본문의 **소유자 필드**(owner_field)를 피해자 id 로
        위조해, 서버가 그대로 신뢰해 '남의 소유로' 레코드를 만드는지(mass-assignment).
      - mode="update" : 본문에 **피해자의 기존 객체 id**(object_id)를 참조해, 권한검사
        없이 그 객체를 바꾸는지(Forged Review 류). content_field 에 마커를 써서
        조회에서 '그 객체가 실제로 바뀌었고 여전히 피해자 소유'인지로 확정.
    """

    write_url: str                       # 쓰기 엔드포인트
    owner_field: str                     # [create] 본문 내 소유자/외래키 필드명(UserId, BasketId)
    attacker_id: str                     # 공격자 A 소유 식별값(create=id, update=소유자값 예:이메일)
    victim_id: str                       # 피해자 B 소유 식별값(위조/소유 확인 대상)
    body_template: dict = field(default_factory=dict)  # 나머지 본문
    method: str = "POST"                 # POST | PUT | PATCH
    attacker_cookies: dict = field(default_factory=dict)
    attacker_headers: dict = field(default_factory=dict)
    # --- 읽기-확인(선택, 강한 확정) ---
    verify_url: str | None = None        # 쓴/바꾼 레코드가 나타나는 조회(GET) 엔드포인트
    verify_urls: list = field(default_factory=list)  # 리드백 후보 전수(단일 verify_url 미상 시 스윕 — id/마커 출현 역추적)
    verify_cookies: dict = field(default_factory=dict)   # 조회 세션(피해자 B 또는 공개)
    verify_headers: dict = field(default_factory=dict)
    marker_field: str | None = None      # [create] 고유 마커를 담을 본문 필드(없으면 owner echo만)
    read_owner_field: str | None = None  # 조회 레코드의 소유자 필드명(기본=owner_field)
    # --- update(객체참조) 모드 ---
    mode: str = "create"                 # "create" | "update"
    object_id_field: str | None = None   # [update] 본문에서 피해자 객체를 가리키는 필드(예: "id")
    object_id: str | None = None         # [update] 피해자 객체의 실제 id(예: 리뷰 _id)
    content_field: str | None = None     # [update] 마커로 덮어쓸 필드(예: "message")
    read_id_field: str | None = None     # [update] 조회 레코드의 id 필드명(기본=object_id_field)
    # --- seed-then-forge(자율): object_id 미상일 때 피해자 B 가 레코드를 만들어 id 확보 ---
    #   앱별 리뷰 _id 를 손으로 주는 대신, B 세션으로 레코드를 하나 생성→조회에서 id 를
    #   읽어와(=우리가 만든 레코드라 소유자·id 결정론 확보) 그 레코드를 A 가 수정 시도.
    #   남의 기존 데이터가 아니라 '우리가 심은 B 소유 레코드'만 건드려 공유서버에 가장 안전.
    seed_url: str | None = None          # B 가 레코드를 생성할 엔드포인트(없으면 seed 안 함)
    seed_method: str = "POST"            # 생성 메서드(실패 시 POST↔PUT 폴백 — 생성 verb 불확실 대응)
    seed_body_template: dict = field(default_factory=dict)  # 생성 본문(content_field·소유자 포함)
    seed_headers: dict = field(default_factory=dict)        # 피해자 B 세션 헤더
    seed_cookies: dict = field(default_factory=dict)


def _as_jsonable(v):
    """id 가 순수 숫자면 int 로(서버가 타입 엄격할 수 있음), 아니면 원본 유지."""
    if isinstance(v, str) and v.isdigit():
        try:
            return int(v)
        except ValueError:
            return v
    return v


def _find_field(obj, name):
    """중첩 dict/list 에서 키 name 의 첫 값을 반환(정확 일치 우선, 없으면 대소문자 무시)."""
    lname = name.lower()
    if isinstance(obj, dict):
        if name in obj:
            return obj[name]
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() == lname:
                return v
        for v in obj.values():
            r = _find_field(v, name)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _find_field(v, name)
            if r is not None:
                return r
    return None


def _find_record_with_marker(obj, marker):
    """마커 문자열을 값으로 가진 레코드(dict)를 중첩 구조에서 찾아 반환."""
    if isinstance(obj, dict):
        for v in obj.values():
            if isinstance(v, str) and marker in v:
                return obj
        for v in obj.values():
            r = _find_record_with_marker(v, marker)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _find_record_with_marker(v, marker)
            if r is not None:
                return r
    return None


def _find_record_by_id(obj, id_field, id_value):
    """id_field 값이 id_value 와 같은 레코드(dict)를 중첩 구조에서 찾아 반환."""
    if isinstance(obj, dict):
        v = obj.get(id_field)
        if v is not None and str(v) == str(id_value):
            return obj
        for vv in obj.values():
            r = _find_record_by_id(vv, id_field, id_value)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for vv in obj:
            r = _find_record_by_id(vv, id_field, id_value)
            if r is not None:
                return r
    return None


class BodyIDORDetector(Detector):
    vuln_type = VULN_IDOR

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    # 네트워크 경계 — 테스트에서 가짜로 교체(오프라인 결정론 검증)
    def _send(self, method, url, body, cookies, headers):
        r = requests.request(method.upper(), url, json=body, cookies=cookies,
                             headers=headers or {}, timeout=self.timeout)
        try:
            js = r.json()
        except Exception:  # noqa: BLE001
            js = None
        return r.status_code, js, (r.text or "")

    def _read(self, url, cookies, headers):
        r = requests.get(url, cookies=cookies, headers=headers or {}, timeout=self.timeout)
        try:
            js = r.json()
        except Exception:  # noqa: BLE001
            js = None
        return r.status_code, js, (r.text or "")

    def run(self, session, target: BodyIDORTarget) -> list[Finding]:  # type: ignore[override]
        if str(target.victim_id) == str(target.attacker_id):
            return []  # 두 식별값이 같으면 교차가 성립하지 않음
        if target.mode == "update":
            return self._run_update(target)
        return self._run_create(target)

    def _run_create(self, target: BodyIDORTarget) -> list[Finding]:
        import uuid
        marker = "idor" + uuid.uuid4().hex[:8]
        body = dict(target.body_template)
        body[target.owner_field] = _as_jsonable(target.victim_id)
        if target.marker_field:
            body[target.marker_field] = f"{body.get(target.marker_field, '')}{marker}"

        # 1) 위조 쓰기(공격자 A 세션, 소유자=피해자)
        try:
            st, js, _tx = self._send(target.method, target.write_url, body,
                                     target.attacker_cookies, target.attacker_headers)
        except Exception:  # noqa: BLE001
            return []
        if st not in (200, 201):
            return []

        read_owner_field = target.read_owner_field or target.owner_field

        # 2) 읽기-확인(강): 마커 레코드를 찾아 소유자가 실제로 피해자인지.
        #    verify_url(단일)이 있으면 그걸, 없고 verify_urls(후보 전수)가 있으면 **스윕**해
        #    쓴 마커가 '어느' 피해자 조회에 나타나는지 역추적(id/마커 출현 기반, 엔드포인트 쌍
        #    하드코딩 불필요 — 범용 링킹). 둘 중 하나라도 있으면 echo 로 떨어지지 않음(0-FP).
        readback_urls = ([target.verify_url] if target.verify_url
                         else list(target.verify_urls or []))
        if readback_urls and target.marker_field:
            for u in readback_urls:
                try:
                    _rst, rjs, _rtx = self._read(u, target.verify_cookies,
                                                 target.verify_headers)
                except Exception:  # noqa: BLE001
                    continue
                rec = _find_record_with_marker(rjs, marker) if rjs is not None else None
                if rec is None:
                    continue                       # 이 조회엔 안 나타남 → 다음 후보
                stored_owner = _find_field(rec, read_owner_field)
                if str(stored_owner) == str(target.victim_id):
                    return [self._finding(
                        target, marker, signal="body-idor-verified", confidence=0.9,
                        stored_owner=stored_owner, how="readback",
                        note=("공격자 A 세션으로 쓴 레코드가 조회에서 피해자 소유로 확인됨 "
                              f"({read_owner_field}={stored_owner}=피해자). 서버가 클라이언트가 "
                              "보낸 소유자 필드를 그대로 신뢰함."))]
                # 마커 레코드가 '세션 사용자(attacker)로 교정'돼 저장됨 → safe(확정적 음성)
                return []
            # 모든 후보에서 마커 레코드 미발견 → 확정 불가(과탐 방지: finding 없음)
            return []

        # 3) 읽기-확인 불가 → 응답 echo 차등(약): 응답의 소유자가 피해자로 되돌아오면 의심
        echoed = _find_field(js, read_owner_field)
        if echoed is not None and str(echoed) == str(target.victim_id):
            return [self._finding(
                target, marker, signal="body-idor-echo", confidence=0.6,
                stored_owner=echoed, how="echo",
                note=("응답이 소유자 필드를 피해자 id 로 되돌림(서버가 클라 값 신뢰로 추정). "
                      "읽기-확인 엔드포인트가 없어 저장 사실 미확정 — verify_url 로 승격 권장."))]
        return []

    def _finding(self, target, marker, *, signal, confidence, stored_owner, how, note,
                 field_label=None, forged_value=None):
        fl = field_label or target.owner_field
        fv = forged_value if forged_value is not None else target.victim_id
        auth_flags = ""
        if target.attacker_headers:
            auth_flags = " " + " ".join(
                f'-H "{k}: Bearer <ATTACKER_TOKEN>"' if k.lower() == "authorization"
                else f'-H "{k}: <{k}>"' for k in target.attacker_headers)
        elif target.attacker_cookies:
            auth_flags = " " + " ".join(
                f'-b "{k}=<ATTACKER_{k.upper()}>"' for k in target.attacker_cookies)
        method = target.method.upper()
        if how == "update-readback" and method == "POST":
            method = "PATCH"
        complete_poc = {
            "type": "body-idor",
            "curl": (f"curl -s -X {method}{auth_flags} "
                     f"-H 'Content-Type: application/json' "
                     f"-d '{{\"{fl}\": {json.dumps(_as_jsonable(fv))}, ...}}' "
                     f"\"{target.write_url}\""),
            "note": note,
        }
        return Finding(
            vuln_type=self.vuln_type,
            location={"url": target.write_url, "method": method, "param": fl},
            signal=signal,
            confidence=confidence,
            evidence=Evidence(
                request=(f"공격자(A, {target.attacker_id}) 세션으로 "
                         f"{fl}={fv}(피해자 소유) 대상 쓰기"),
                response_excerpt=f"{fl}={fv} → stored_owner={stored_owner} (marker={marker})",
                detail={
                    "mode": target.mode,
                    "field": fl,
                    "forged_value": fv,
                    "attacker_id": target.attacker_id,
                    "victim_id": target.victim_id,
                    "stored_owner": stored_owner,
                    "confirm_by": how,
                    "marker": marker,
                    "complete_poc": complete_poc,
                },
            ),
            repro_steps=[
                f"A 세션으로 {target.write_url} 에 {fl}={fv}(피해자) 로 쓰기",
                (f"조회({target.verify_url})에서 대상 객체가 피해자 소유로 바뀜/생성됨 확인"
                 if how in ("readback", "update-readback") else "응답의 소유자 필드가 피해자 id 로 반환됨"),
                "서버가 클라이언트 제공 소유자/객체참조를 권한검사 없이 신뢰 → 남의 소유에 쓰기 성립",
            ],
            preconditions={"accounts": ["A", "B"], "type": "mass-assignment" if target.mode == "create"
                           else "object-reference", "field": fl},
        )

    def _seed_victim_object(self, target: BodyIDORTarget) -> str | None:
        """피해자 B 세션으로 레코드를 하나 생성하고, 조회에서 그 레코드의 id 를 확보한다.

        우리가 만든 레코드라 'id·소유자(B)'가 결정론으로 확보된다(남의 데이터 미접촉).
        생성 verb 가 불확실하므로 seed_method 우선, 실패 시 POST↔PUT 폴백(최대 2회).
        조회에서 씨앗 마커로 레코드를 찾고, 소유자가 실제 B 인지까지 확인(귀속 보장).
        실패 시 None → 호출측이 미탐 처리.
        """
        if not (target.content_field and target.verify_url):
            return None
        import uuid
        seed_marker = "seed" + uuid.uuid4().hex[:8]
        body = dict(target.seed_body_template)
        body[target.content_field] = f"{body.get(target.content_field, '')}{seed_marker}".strip()
        methods: list[str] = [(target.seed_method or "POST").upper()]
        for m in ("POST", "PUT"):          # 생성 verb 폴백(중복 제외, 최대 2종)
            if m not in methods:
                methods.append(m)
        created = False
        for m in methods[:2]:
            try:
                st, _js, _tx = self._send(m, target.seed_url, body,
                                          target.seed_cookies, target.seed_headers)
            except Exception:  # noqa: BLE001
                continue
            if st in (200, 201):
                created = True
                break
        if not created:
            return None
        try:
            _r, rjs, _t = self._read(target.verify_url, target.seed_cookies, target.seed_headers)
        except Exception:  # noqa: BLE001
            return None
        rec = _find_record_with_marker(rjs, seed_marker) if rjs is not None else None
        if not isinstance(rec, dict):
            return None
        read_id_field = target.read_id_field or target.object_id_field or "_id"
        rid = rec.get(read_id_field)
        if rid is None:                    # 추론한 id 필드가 비면 흔한 후보로 보강
            rid = rec.get("_id") or rec.get("id")
        if rid is None:
            return None
        # 씨앗이 실제로 B 소유로 저장됐는지 확인 — 아니면 'A 가 B 걸 바꿨다'를 귀속할 수 없음
        if target.read_owner_field is not None:
            owner = _find_field(rec, target.read_owner_field)
            if owner is not None and str(owner) != str(target.victim_id):
                return None
        return str(rid)

    def _run_update(self, target: BodyIDORTarget) -> list[Finding]:
        """[update] 피해자의 기존 객체를 id 로 참조해 권한검사 없이 바꾸는지(Forged Review 류).

        확정: 바꾼 뒤 조회에서 '그 객체가 A 마커로 바뀌었고' 소유자는 여전히 피해자인지.
        object_id 가 주어지면 그걸, 없고 seed_url 이 있으면 B 가 심은 레코드의 id 를 쓴다
        (seed-then-forge 자율). 둘 다 없으면 확정 불가 → 미탐.
        """
        if not (target.content_field and target.verify_url):
            return []
        object_id = target.object_id
        if object_id is None and target.seed_url:
            object_id = self._seed_victim_object(target)
        if object_id is None:
            return []
        import uuid
        marker = "idor" + uuid.uuid4().hex[:8]
        id_field = target.object_id_field or "id"
        body = dict(target.body_template)
        body[id_field] = _as_jsonable(object_id)
        body[target.content_field] = f"{body.get(target.content_field, '')}{marker}".strip()
        method = target.method if target.method.upper() != "POST" else "PATCH"
        try:
            st, _js, _tx = self._send(method, target.write_url, body,
                                      target.attacker_cookies, target.attacker_headers)
        except Exception:  # noqa: BLE001
            return []
        if st not in (200, 201):
            return []
        try:
            _r, rjs, _t = self._read(target.verify_url, target.verify_cookies, target.verify_headers)
        except Exception:  # noqa: BLE001
            rjs = None
        read_id_field = target.read_id_field or id_field
        rec = _find_record_by_id(rjs, read_id_field, object_id) if rjs is not None else None
        if not isinstance(rec, dict):
            return []
        changed = marker in str(rec.get(target.content_field, ""))
        owner_val = _find_field(rec, target.read_owner_field) if target.read_owner_field else None
        owner_is_victim = (target.read_owner_field is None) or str(owner_val) == str(target.victim_id)
        if changed and owner_is_victim:
            return [self._finding(
                target, marker, signal="body-idor-verified", confidence=0.9,
                stored_owner=(owner_val if owner_val is not None else target.victim_id),
                how="update-readback", field_label=id_field, forged_value=object_id,
                note=(f"공격자 A 가 피해자 소유 객체(id={object_id})를 권한검사 없이 수정함 "
                      "(조회에서 내용이 A 마커로 바뀌고 소유자는 여전히 피해자). 본문 객체참조 IDOR."))]
        return []
