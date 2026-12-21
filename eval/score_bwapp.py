"""bWAPP 독립 GT 채점기 (읽기 전용).

GT = bWAPP v2.2 공식 버그 목록(bugs.txt)의 SQLi/XSS/HTMLi/IDOR 항목, 1항목 = 1 root.
사용: python3 eval/score_bwapp.py [--gt eval/bwapp_gt.csv] [--bugs eval/bwapp_bugs_v2.2.txt] [--md out.md] reports/*.json
판정 규칙(finding 단위, (클래스, 페이지)로 접음):
  TP          : 그 페이지가 같은 클래스의 GT 항목(별칭 포함)
  HTMLi       : XSS finding 이 HTML Injection 버그 페이지 → XSS TP 가 아니라 HTMLi 로 별도 집계
  타버그페이지 : 페이지가 bugs.txt 의 다른 버그 페이지(사람 라벨 필요; SQLi 가 XPath/LDAP 등 다른 주입
                 페이지면 '오분류 의심')
  목록외      : bugs.txt 에 없는 페이지(사람 라벨 필요)
TP 가 아닌 것은 자동으로 FP 로 세지 않는다. 사람 라벨 전까지 '미판정'이다.
추가 GT(bwapp_gt_extra.csv): 공식 목록엔 없지만 직접 재현으로 실제 취약점이 확인된 root.
  공식 GT 와 섞지 않고 '공식' / '공식+추가' 두 기준을 따로 보고한다.
사람 라벨(bwapp_labels.csv): 직접 재현으로 FP 확정 또는 미판정 유지로 판정된 (클래스, 페이지).
"""
import argparse, csv, glob, json, os, sys
from collections import defaultdict
from urllib.parse import urlsplit

OTHER_INJ = ("xmli_", "ldapi", "commandi", "phpi", "ssii", "iframei", "maili")


def load_gt(path):
    gt = {}          # page -> (class, root_page, scope)
    roots = defaultdict(dict)   # class -> root_page -> scope
    for r in csv.DictReader(open(path, encoding="utf-8")):
        roots[r["class"]][r["page"]] = r["scope"]
        gt[r["page"]] = (r["class"], r["page"], r["scope"])
        for a in filter(None, (r["aliases"] or "").split(";")):
            gt[a] = (r["class"], r["page"], r["scope"])
    return gt, roots


def load_extra(path):
    ex = defaultdict(set)
    if path and os.path.exists(path):
        for r in csv.DictReader(open(path, encoding="utf-8")):
            ex[r["class"]].add(r["page"])
    return ex


def load_labels(path):
    lab = {}
    if path and os.path.exists(path):
        for r in csv.DictReader(open(path, encoding="utf-8")):
            lab[(r["class"], r["page"])] = r["label"]
    return lab


def load_bug_pages(path):
    pages = {}
    for line in open(path, encoding="utf-8"):
        if "," not in line:
            continue
        name, page = line.rsplit(",", 1)
        page = page.strip().split("?")[0].lstrip("./")
        if page and page != "portal.php" and not name.startswith("/"):
            pages.setdefault(page, name.strip())
    return pages


def findings_of(path):
    try:
        d = json.load(open(path, encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(d, dict) or "findings" not in d:
        return None
    out = []
    for f in d["findings"] or []:
        if not isinstance(f, dict):
            continue
        loc = f.get("location") or {}
        url = loc.get("url") or f.get("url") or ""
        param = loc.get("param") or f.get("param") or ""
        vt = (f.get("vuln_type") or "").lower()
        vt = {"sql_injection": "sqli", "sql injection": "sqli", "xss_reflected": "xss",
              "xss_stored": "xss"}.get(vt, vt)
        out.append((vt, url, param))
    return out


ANY_HOST = False   # --any-host: 서버 레인처럼 bWAPP 가 :8888 이 아닌 포트에 떠 있을 때(파일명으로 앱 구분)


def is_bwapp(fs):
    if ANY_HOST:
        return True
    hosts = {urlsplit(u).netloc for _, u, _ in fs if u.startswith("http")}
    return any(h.endswith(":8888") for h in hosts)


def classify(vt, url, gt, bugs, extra=None, labels=None):
    path = urlsplit(url).path if url.startswith("http") else url.split("?")[0]
    page = os.path.basename(path)
    if extra and page in extra.get(vt, ()):
        return "TP(추가)", page, page
    lab = (labels or {}).get((vt, page))
    if lab == "FP":
        return "FP(라벨)", page, None
    if page in gt:
        c, root, scope = gt[page]
        if c == vt:
            return "TP", page, root
        if vt == "xss" and c == "htmli":
            return "HTMLi", page, root
        return "타버그페이지", page, None
    if page in bugs:
        if vt == "sqli" and page.startswith(OTHER_INJ):
            return "오분류의심", page, None
        return "타버그페이지", page, None
    if not path.endswith(".php"):
        return "목록외(비bWAPP경로)", path, None
    return "목록외", page, None


def score(path, gt, roots, bugs, extra=None, labels=None):
    fs = findings_of(path)
    if not fs or not is_bwapp(fs):
        return None
    keys = {}
    for vt, url, param in fs:
        cat, page, root = classify(vt, url, gt, bugs, extra, labels)
        keys.setdefault((vt, page), (cat, root))
    hit = defaultdict(set)
    hit_extra = defaultdict(set)
    cats = defaultdict(list)
    for (vt, page), (cat, root) in keys.items():
        cats[cat].append(f"{vt}:{page}")
        if cat == "TP(추가)":
            hit_extra[vt].add(root)
        elif root:
            hit["htmli" if cat == "HTMLi" else vt].add(root)
    res = {"report": path, "raw": len(fs), "keys": len(keys), "cats": cats, "hit": hit,
           "hit_extra": hit_extra}
    for c in ("sqli", "xss"):
        n_ex = len((extra or {}).get(c, ()))
        res[c + "+"] = (len(hit[c]) + len(hit_extra[c]), len(roots[c]) + n_ex)
    for c in ("sqli", "xss", "htmli", "idor"):
        allr = roots[c]
        core = {p for p, s in allr.items() if s == "core"}
        res[c] = (len(hit[c]), len(allr), len(hit[c] & core), len(core))
    return res


def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--gt", default=os.path.join(here, "bwapp_gt.csv"))
    ap.add_argument("--bugs", default=os.path.join(here, "bwapp_bugs_v2.2.txt"))
    ap.add_argument("--extra", default=os.path.join(here, "bwapp_gt_extra.csv"))
    ap.add_argument("--labels", default=os.path.join(here, "bwapp_labels.csv"))
    ap.add_argument("--md")
    ap.add_argument("--any-host", action="store_true",
                    help="호스트 포트 검사 생략(서버 레인 bWAPP 포트 88xx/89xx 등). bWAPP 리포트만 넘길 것")
    ap.add_argument("reports", nargs="+")
    a = ap.parse_args()
    global ANY_HOST
    ANY_HOST = a.any_host
    gt, roots = load_gt(a.gt)
    bugs = load_bug_pages(a.bugs)
    extra, labels = load_extra(a.extra), load_labels(a.labels)
    paths = sorted({p for g in a.reports for p in glob.glob(g, recursive=True) if "nearmiss" not in p})
    rows = [r for r in (score(p, gt, roots, bugs, extra, labels) for p in paths) if r]
    lines = ["| 리포트 | 원 finding | (클래스,페이지) | SQLi 공식 (core) | XSS 공식 (core) | XSS 공식+추가 | HTMLi | IDOR | FP(라벨) | 미판정(타버그/목록외/오분류의심) |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        f = lambda c: f"{r[c][0]}/{r[c][1]} ({r[c][2]}/{r[c][3]})"
        und = len(r["cats"].get("타버그페이지", [])) + len(r["cats"].get("목록외", [])) \
            + len(r["cats"].get("목록외(비bWAPP경로)", [])) + len(r["cats"].get("오분류의심", []))
        fp = len(r["cats"].get("FP(라벨)", []))
        lines.append(f"| {os.path.relpath(r['report'])} | {r['raw']} | {r['keys']} | {f('sqli')} | {f('xss')} | "
                     f"{r['xss+'][0]}/{r['xss+'][1]} | "
                     f"{r['htmli'][0]}/{r['htmli'][1]} | {r['idor'][0]}/{r['idor'][1]} | {fp} | {und} |")
    lines.append("")
    lines.append("## 미판정 상세 (사람 라벨 필요)")
    for r in rows:
        det = {k: v for k, v in r["cats"].items() if k not in ("TP", "HTMLi", "TP(추가)")}
        if det:
            lines.append(f"- **{os.path.relpath(r['report'])}**: " + "; ".join(
                f"{k}: {', '.join(sorted(v))}" for k, v in sorted(det.items())))
    out = "\n".join(lines)
    print(out)
    if a.md:
        open(a.md, "w", encoding="utf-8").write(out + "\n")


if __name__ == "__main__":
    main()
