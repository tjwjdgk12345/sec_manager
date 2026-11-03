"""JS 정적 분석 테스트 (오프라인 — 네트워크 없음).

가짜 JS 번들에서 엔드포인트/id경로/파라미터/라우트를 추출하고, build_web_profile 이
이를 '안 눌러본' 입력 지점으로 승격하는지 결정론 검증.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.recon.js_analyzer import harvest_js  # noqa: E402
from src.recon.profile import CrawlResult, build_web_profile  # noqa: E402

# Juice Shop 류 Angular 번들에서 흔한 패턴들
_JS = r"""
  this.http.get('/rest/products/search?q='+term);
  const u = `/rest/basket/${this.id}`;
  axios.get('/api/Users/:id/profile');
  fetch('/rest/track-order/'+orderId);
  const routes = [{ path: 'administration', component: A }, { path: 'score-board' }];
  this.http.post('/rest/user/login', body);
  window.location = 'https://evil.example/not-an-endpoint';
  this.http.get(`${this.hostServer}/rest/wallet/${walletId}`);
  const img = `https://cdn.evil/thumb/${vid}`;
  const yt = `//img.youtube.com/vi/${videoId}/hqdefault.jpg`;
  const vt = `//vumbnail.com/${videoId}.jpg`;
"""


def test_harvest_endpoints_params_idpaths_routes():
    h = harvest_js([_JS])
    assert "/rest/products/search" in h.endpoints, h.endpoints
    assert "/rest/user/login" in h.endpoints, h.endpoints
    # 쿼리 파라미터 q
    assert "q" in h.params.get("/rest/products/search", set()), h.params
    # id 템플릿 경로 세 종류(따옴표뒤 ${}, 호스트접두 ${}, :id)
    assert "/rest/basket/{id}" in h.id_paths, h.id_paths
    assert "/api/Users/{id}" in h.id_paths, h.id_paths
    # 호스트 변수가 앞서는 템플릿(`${host}/rest/wallet/${id}`)도 내부 객체 경로로 잡음
    assert "/rest/wallet/{id}" in h.id_paths, h.id_paths
    # 외부 호스트 썸네일 템플릿(https:// 또는 //host 프로토콜-상대)은 id 경로로 안 잡힘(오염 방지)
    assert not any("thumb" in p for p in h.id_paths), h.id_paths
    assert not any(p.startswith("//") for p in h.id_paths), h.id_paths
    assert not any("youtube" in p or "vumbnail" in p for p in h.id_paths), h.id_paths
    # SPA 라우트
    assert "/administration" in h.routes and "/score-board" in h.routes, h.routes
    # 외부 호스트는 엔드포인트로 안 잡힘
    assert not any("evil.example" in e for e in h.endpoints)


def _empty_profile_parts():
    crawl = CrawlResult(seed="http://localhost/", scope_host="localhost")
    from src.browser.network import NetworkProfile
    return crawl, NetworkProfile(scope_host="localhost")


def test_build_profile_promotes_js_surface():
    crawl, net = _empty_profile_parts()
    prof = build_web_profile("http://localhost/", crawl, net, js_texts=[_JS])
    # 크롤이 아무것도 못 찾아도 JS 정적 분석만으로 입력 지점이 생김
    by = {(ip.kind, ip.location, ip.param) for ip in prof.input_points}
    assert ("api_param", "/rest/products/search", "q") in by, by
    assert ("path_id", "/rest/basket/{id}", "id") in by, by
    assert ("path_id", "/api/Users/{id}", "id") in by, by
    # 소스가 js-static 으로 표기돼 추적 가능
    assert any(ip.source.startswith("js-static") for ip in prof.input_points)


def test_no_js_is_noop():
    crawl, net = _empty_profile_parts()
    prof = build_web_profile("http://localhost/", crawl, net, js_texts=None)
    assert prof.input_points == [] or all(
        ip.source != "js-static" for ip in prof.input_points)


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
