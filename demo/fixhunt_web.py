# -*- coding: utf-8 -*-
"""브라우저(Pyodide) 데모용 연결부. fixhunt 의 HTTP 를 브라우저 XHR 로 바꾸고 JS 에서 부를 함수를 둔다.

받은 소스는 브라우저 메모리(가상 파일 시스템)에서 풀고 읽기만 한다. 분석 대상 코드는 실행하지 않는다."""
import json
import re

import js
from fixhunt import diff, fetch

# CORS 를 허용하는 곳만 브라우저에서 부를 수 있다 (Maven Central 은 허용하지 않음)
ALLOWED = ("https://api.osv.dev/", "https://registry.npmjs.org/", "https://pypi.org/",
           "https://files.pythonhosted.org/", "https://api.github.com/")


def _http(url, data=None, accept="application/json"):
    if not url.startswith(ALLOWED):
        if url.startswith("https://repo1.maven.org/"):
            raise fetch.FetchError("브라우저 데모는 Maven Central 에서 받을 수 없습니다 (CORS 미허용). "
                                   "수정 커밋이 있으면 'GitHub 커밋' 으로 보세요")
        raise fetch.FetchError("데모에서 허용하지 않는 주소: %s" % url)
    x = js.XMLHttpRequest.new()
    x.open("POST" if data is not None else "GET", url, False)   # 동기 요청 (데모 단순화)
    x.overrideMimeType("text/plain; charset=x-user-defined")    # 바이트 그대로 받기
    if accept != "*/*":
        x.setRequestHeader("Accept", accept)
    if data is not None:
        x.setRequestHeader("Content-Type", "application/json")
    try:
        x.send(data.decode("utf-8") if data is not None else None)
    except Exception as e:  # 네트워크·CORS 오류
        raise fetch.FetchError("%s → 받지 못함 (%s)" % (url, e))
    if x.status == 403 and "api.github.com" in url:
        raise fetch.FetchError("GitHub API 비인증 한도(시간당 60회)를 넘었습니다. 잠시 뒤 다시 시도하세요")
    if x.status >= 400 or x.status == 0:
        raise fetch.FetchError("%s → HTTP %d" % (url, x.status))
    body = x.responseText.encode("utf-16-le")[::2]   # x-user-defined: 바이트 b → U+F700+b, 하위 바이트가 원래 값
    if len(body) > fetch.MAX_ARCHIVE:
        raise fetch.FetchError("너무 큼: %s" % url)
    return body


fetch.http = _http


def _out(fn):
    try:
        return json.dumps({"ok": True, "data": fn()}, ensure_ascii=False)
    except Exception as e:  # 데모: 오류는 화면에 그대로 보여 준다
        return json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)


def advisory(vid):
    return _out(lambda: fetch.advisory(vid))


def diff_package(eco, name, old, new):
    return _out(lambda: _full(diff.build({"type": "package", "ecosystem": eco, "name": name, "old": old, "new": new})))


def diff_github(repo, new, old):
    spec = {"type": "github", "repo": repo, "new": new}
    if old:
        spec["old"] = old
    return _out(lambda: _full(diff.build(spec)))


def _full(d):
    return {"overview": diff.overview(d, top=40), "diff_id": d["id"]}


def ranked(diff_id, focus, limit):
    def run():
        d = diff.store.load_diff(diff_id)
        if focus:
            re.compile(focus)
        return {"hunks": diff.rank(d, focus or None, 0.0)[:int(limit)], "stats": d["stats"],
                "old": d["old"], "new": d["new"], "skipped": d["skipped"][:30],
                "changelog_hints": d["changelog_hints"][:15]}
    return _out(run)


def _vkey(v):
    """정렬용 버전 키: 숫자 부분만 비교, 프리릴리스(-rc, a1 등)는 뒤로 빼지 않고 제외 대상."""
    m = re.match(r"^v?(\d+(?:\.\d+)*)$", v)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def prev_version(eco, name, fixed):
    """수정 버전 바로 전의 정식 릴리스 (권고에 마지막 영향 버전이 없을 때 비교 기준)."""
    def run():
        e = eco.lower()
        if e == "npm":
            vers = list((fetch.http_json("https://registry.npmjs.org/" + name).get("versions") or {}).keys())
        elif e == "pypi":
            vers = list((fetch.http_json("https://pypi.org/pypi/%s/json" % name).get("releases") or {}).keys())
        else:
            raise ValueError("npm·PyPI 만 지원")
        fk = _vkey(fixed)
        if fk is None:
            raise ValueError("수정 버전 형식을 해석할 수 없음: %s" % fixed)
        older = sorted((k, v) for v in vers for k in [_vkey(v)] if k is not None and k < fk)
        if not older:
            raise ValueError("%s 보다 이전 버전이 없음" % fixed)
        return older[-1][1]
    return _out(run)
