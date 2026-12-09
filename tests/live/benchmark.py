# -*- coding: utf-8 -*-
"""실제 CVE 로 정확도 확인 (네트워크 필요): 실제 수정 코드가 점수 순위 몇 위에 오는지.

    python tests/live/benchmark.py            # 표 출력, 기대 순위 밖이면 exit 1

각 사례의 'fix' 는 공개된 수정 커밋에서 실제로 고친 파일(정답)이다. 받은 코드는 실행하지 않고 읽기만 한다.
결과 표는 GITHUB_STEP_SUMMARY 가 있으면 거기에도 쓴다."""
import os
import re
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
os.environ.setdefault("FIXHUNT_HOME", tempfile.mkdtemp(prefix="fixhunt-bench-"))

from fixhunt import diff, fetch  # noqa: E402

# (이름, CVE, spec, focus, 정답 파일 정규식, 이 순위 안에 들어야 통과)
CASES = [
    ("minimist 프로토타입 오염 · 패키지 비교", "CVE-2021-44906",
     {"type": "package", "ecosystem": "npm", "name": "minimist", "old": "1.2.5", "new": "1.2.6"},
     None, r"^index\.js$", 1),
    ("minimist · 수정 커밋 (git 부분 복제)", "CVE-2021-44906",
     {"type": "git", "repo": "https://github.com/minimistjs/minimist", "new": "34e20b8461118608703d6485326abbb8e35e1703"},
     None, r"^index\.js$", 1),
    ("minimist · 수정 커밋 (GitHub API)", "CVE-2021-44906",
     {"type": "github", "repo": "minimistjs/minimist", "new": "34e20b8461118608703d6485326abbb8e35e1703"},
     None, r"^index\.js$", 1),
    ("Text4Shell · 수정 커밋 + focus", "CVE-2022-42889",
     {"type": "github", "repo": "apache/commons-text", "new": "b9b40b903e2d1f9935039803c9852439576780ea"},
     "script|dns|url", r"^src/main/", 5),
    ("requests 프록시 인증 헤더 노출 · 패키지 비교", "CVE-2023-32681",
     {"type": "package", "ecosystem": "PyPI", "name": "requests", "old": "2.30.0", "new": "2.31.0"},
     None, r"(^|/)requests/sessions\.py$", 3),
    ("urllib3 리다이렉트 시 Cookie 유지 · 패키지 비교", "CVE-2023-43804",
     {"type": "package", "ecosystem": "PyPI", "name": "urllib3", "old": "2.0.5", "new": "2.0.6"},
     None, r"(^|/)urllib3/(util/retry|_base_connection|poolmanager)\.py$", 5),
    ("Jinja2 xmlattr 속성 주입 · 패키지 비교", "CVE-2024-22195",
     {"type": "package", "ecosystem": "PyPI", "name": "Jinja2", "old": "3.1.2", "new": "3.1.3"},
     None, r"(^|/)jinja2/filters\.py$", 5),
]

# 권고 조회가 패키지·수정 버전·수정 커밋을 제대로 찾는지
ADVISORIES = [
    ("CVE-2021-44906", "minimist", "1.2.6", "34e20b8"),
    ("CVE-2023-32681", "requests", "2.31.0", None),
    ("CVE-2022-42889", "org.apache.commons:commons-text", "1.10.0", None),
]


def rank_of(d, focus, rx):
    ranked = diff.rank(d, focus)
    for i, h in enumerate(ranked, 1):
        if re.search(rx, h["file"]):
            return i, h
    return None, None


def main():
    rows, bad = [], 0
    for name, cve, spec, focus, rx, top in CASES:
        t = time.time()
        try:
            d = diff.build(dict(spec))
            r, h = rank_of(d, focus, rx)
            secs = time.time() - t
            ok = r is not None and r <= top
            got = "%d위" % r if r else "없음"
            detail = "%s:%d (점수 %.1f)" % (h["file"], h["new_start"], h["score"]) if h else "-"
            stats = "%d파일·hunk %d" % (d["stats"]["files"], d["stats"]["hunks"])
        except Exception as e:  # 네트워크 오류도 실패로 남긴다
            ok, got, detail, stats, secs = False, "오류", str(e)[:120], "-", time.time() - t
        bad += not ok
        rows.append("| %s | %s | %s | %s | %d위 안 | %s %s | %s | %.0fs |" % (
            name, cve, ("focus `%s`" % focus) if focus else "-", stats, top, got, "✅" if ok else "❌",
            detail.replace("|", "\|"), secs))
    adv_rows = []
    for cve, pkg, fixed, commit in ADVISORIES:
        try:
            a = fetch.advisory(cve)
            pkgs = [x for x in a["affected"] if x["name"] == pkg]
            fixes = {f for x in pkgs for r in x["ranges"] for f in r["fixed"]}
            ok = bool(pkgs) and fixed in fixes and (commit is None or any(c["commit"].startswith(commit) for c in a["fix_commits"]))
            got = "%s · 수정 %s%s" % (a["id"], ", ".join(sorted(fixes)) or "-",
                                    " · 커밋 %d개" % len(a["fix_commits"]) if a["fix_commits"] else "")
        except Exception as e:
            ok, got = False, "오류: %s" % str(e)[:100]
        bad += not ok
        adv_rows.append("| %s | %s %s | %s %s |" % (cve, pkg, fixed, got, "✅" if ok else "❌"))
    md = ["### fixhunt 정확도 벤치마크 (실제 CVE)", "",
          "실제 수정 파일(정답)이 점수 순위 몇 위에 오는지. 받은 코드는 실행하지 않고 읽기만 합니다.", "",
          "| 사례 | CVE | 옵션 | 디프 크기 | 기준 | 정답 순위 | 정답 hunk | 시간 |", "|---|---|---|---|---|---|---|---|"] + rows + [
          "", "#### 권고 조회", "", "| CVE | 기대 (패키지 수정버전) | 결과 |", "|---|---|---|"] + adv_rows + [
          "", "실패 %d건" % bad, ""]
    text = "\n".join(md)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text + "\n")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
