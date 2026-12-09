# -*- coding: utf-8 -*-
"""소스 가져오기: OSV 권고, 레지스트리 패키지(npm·PyPI·Maven), git 저장소.

내려받은 것은 신뢰하지 않는다: 압축은 경로 이탈·링크·장치 파일·크기를 막으며 풀고, 절대 실행하지 않는다.
"""
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import urllib.parse
import urllib.request
import zipfile

from . import __version__, store

UA = "fixhunt/%s (+https://github.com/yeomyaloo/fixhunt)" % __version__
MAX_ARCHIVE = 200 * 1024 * 1024
MAX_FILE = 20 * 1024 * 1024
MAX_MEMBERS = 50000
TIMEOUT = 60


class FetchError(Exception):
    pass


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """리다이렉트로 http 로 내려가지 않게 한다 (받은 압축을 중간에서 바꿔칠 수 있음)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise urllib.error.HTTPError(req.full_url, code, "https 가 아닌 곳으로 리다이렉트: %s" % newurl,
                                         headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirect)


def http(url, data=None, accept="application/json"):
    if not url.startswith("https://"):
        raise FetchError("https 만 허용: %s" % url)
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, "Accept": accept})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with _OPENER.open(req, timeout=TIMEOUT) as r:
            body = r.read(MAX_ARCHIVE + 1)
    except urllib.error.HTTPError as e:
        raise FetchError("%s → HTTP %d%s" % (url, e.code, " (%s)" % e.msg if 300 <= e.code < 400 else ""))
    except urllib.error.URLError as e:
        raise FetchError("%s → %s" % (url, e.reason))
    if len(body) > MAX_ARCHIVE:
        raise FetchError("너무 큼: %s" % url)
    return body


def http_json(url, payload=None):
    return json.loads(http(url, json.dumps(payload).encode() if payload is not None else None).decode("utf-8"))


# ------------------------------------------------------------------ OSV
COMMIT_RE = re.compile(r"https://(github\.com|gitlab\.com)/([^/]+/[^/]+?)(?:\.git)?/(?:-/)?commit/([0-9a-f]{7,40})")


def advisory(vuln_id, _depth=0):
    """OSV 권고 요약: 패키지, 영향·수정 버전, 수정 커밋 후보.

    CVE 레코드는 패키지 정보가 없는 경우가 많아, 그러면 별칭(GHSA 등)을 따라가 합친다."""
    vuln_id = vuln_id.strip()
    if not re.match(r"^[A-Za-z0-9._:-]{3,80}$", vuln_id):
        raise ValueError("권고 ID 형식이 아님: %s" % vuln_id)
    v = http_json("https://api.osv.dev/v1/vulns/" + urllib.parse.quote(vuln_id))
    if _depth == 0 and not any(a.get("package", {}).get("name") for a in v.get("affected", [])):
        for alias in sorted(v.get("aliases", []), key=lambda x: not x.startswith("GHSA")):
            try:
                other = advisory(alias, 1)
            except FetchError:
                continue
            if any(a["name"] for a in other["affected"]):
                other["looked_up_via"] = "%s → %s" % (vuln_id, alias)
                other["aliases"] = sorted(set(other["aliases"]) | {vuln_id})
                return other
    affected = []
    for a in v.get("affected", []):
        pkg = a.get("package", {})
        ranges = []
        for r in a.get("ranges", []):
            ev = r.get("events", [])
            ranges.append({"type": r.get("type"), "repo": r.get("repo"),
                           "introduced": [e["introduced"] for e in ev if "introduced" in e],
                           "fixed": [e["fixed"] for e in ev if "fixed" in e],
                           "last_affected": [e["last_affected"] for e in ev if "last_affected" in e]})
        versions = a.get("versions") or []
        affected.append({"ecosystem": pkg.get("ecosystem"), "name": pkg.get("name"), "ranges": ranges,
                         "last_listed_affected": versions[-1] if versions else None,
                         "affected_count": len(versions)})
    commits = []
    for ref in v.get("references", []):
        m = COMMIT_RE.match(ref.get("url", ""))
        if m:
            commits.append({"host": m.group(1), "repo": m.group(2), "commit": m.group(3),
                            "url": ref["url"], "type": ref.get("type")})
    for a in affected:
        for r in a["ranges"]:
            if r["type"] == "GIT" and r["repo"]:
                for fx in r["fixed"]:
                    commits.append({"repo_url": r["repo"], "commit": fx, "type": "OSV_GIT_RANGE"})
    return {"id": v.get("id"), "aliases": v.get("aliases", []), "summary": v.get("summary"),
            "details": (v.get("details") or "")[:3000], "severity": v.get("severity"),
            "published": v.get("published"), "affected": affected, "fix_commits": commits,
            "references": [r.get("url") for r in v.get("references", [])][:30]}


# ------------------------------------------------------------------ 안전한 압축 해제
WIN_DEVICE = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)", re.I)


def _safe_name(name):
    """압축 안 경로를 풀어도 되는 상대 경로로. 위험하면 None.

    Windows 에서도 안전해야 한다: 'C:' 같은 조각은 다른 드라이브에서 풀 때 ntpath.join 이 경로를 그 드라이브로
    바꿔 버리고, ':' 는 대체 데이터 스트림, 장치 이름(aux, nul…)과 끝 점·공백은 열기 자체가 실패한다."""
    name = name.replace("\\", "/")
    if name.startswith("/"):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts:
        return None
    for p in parts:
        if p == ".." or ":" in p or WIN_DEVICE.match(p) or p[-1] in ". " or any(ord(c) < 32 for c in p):
            return None
    return "/".join(parts)


def extract(data, dest, kind):
    """kind: tgz | zip. 위험한 항목은 건너뛰고 건너뛴 목록을 돌려준다."""
    skipped, total, count = [], 0, 0
    tmp = dest + ".partial"
    if os.path.exists(tmp):
        shutil.rmtree(tmp)
    os.makedirs(tmp)

    def put(name, read, size):
        nonlocal total, count
        safe = _safe_name(name)
        if safe is None:
            skipped.append(name + " (경로 이탈·풀 수 없는 이름)")
            return
        if size > MAX_FILE:
            skipped.append(name + " (파일 너무 큼)")
            return
        total += size
        count += 1
        if total > MAX_ARCHIVE or count > MAX_MEMBERS:
            raise FetchError("압축 해제 한도 초과 (zip bomb 의심)")
        out = os.path.join(tmp, *safe.split("/"))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            f.write(read()[:MAX_FILE])

    if kind == "tgz":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for m in tf:
                if not m.isreg():
                    if not m.isdir():
                        skipped.append(m.name + " (링크·장치 파일)")
                    continue
                put(m.name, lambda m=m: tf.extractfile(m).read(), m.size)
    else:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    skipped.append(info.filename + " (심볼릭 링크)")
                    continue
                put(info.filename, lambda i=info: zf.read(i), info.file_size)
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.replace(tmp, dest)
    return skipped


def _strip_single_root(d):
    """package/ 나 name-1.0/ 같은 최상위 폴더 하나만 있으면 그 안을 루트로 본다."""
    entries = os.listdir(d)
    if len(entries) == 1 and os.path.isdir(os.path.join(d, entries[0])):
        return os.path.join(d, entries[0])
    return d


# ------------------------------------------------------------------ 레지스트리
# 첫 글자는 영숫자: '.', '..' 이 경로 조각이 되지 않게
NAME_RE = re.compile(r"^(@[a-z0-9][a-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]{0,213}$")
MAVEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9][A-Za-z0-9._-]*$")
VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,79}$")


def _resolve(ecosystem, name, version):
    eco = ecosystem.lower()
    if not VER_RE.match(version):
        raise ValueError("버전 형식이 아님: %s" % version)
    if eco == "npm":
        if not NAME_RE.match(name):
            raise ValueError("npm 패키지 이름 형식이 아님")
        meta = http_json("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
        v = (meta.get("versions") or {}).get(version)
        if not v:
            raise FetchError("npm %s 에 %s 버전 없음" % (name, version))
        return v["dist"]["tarball"], "tgz", _npm_digest(v["dist"])
    if eco == "pypi":
        if not NAME_RE.match(name):
            raise ValueError("PyPI 패키지 이름 형식이 아님")
        meta = http_json("https://pypi.org/pypi/%s/%s/json" % (urllib.parse.quote(name), urllib.parse.quote(version)))
        urls = meta.get("urls") or []
        sdist = [u for u in urls if u.get("packagetype") == "sdist"]
        wheel = [u for u in urls if u.get("packagetype") == "bdist_wheel"]
        if sdist:
            u = sdist[0]["url"]
            return u, "zip" if u.endswith(".zip") else "tgz", _pypi_digest(sdist[0])
        if wheel:
            return wheel[0]["url"], "zip", _pypi_digest(wheel[0])
        raise FetchError("PyPI %s %s 에 받을 파일 없음" % (name, version))
    if eco == "maven":
        if not MAVEN_RE.match(name):
            raise ValueError("Maven 은 groupId:artifactId 형식")
        g, a = name.split(":")
        base = "https://repo1.maven.org/maven2/%s/%s/%s/" % (g.replace(".", "/"), a, version)
        return base + "%s-%s-sources.jar" % (a, version), "zip", None
    raise ValueError("지원하지 않는 생태계: %s (npm, PyPI, Maven, 또는 fh_diff_git)" % ecosystem)


def _npm_digest(dist):
    """npm dist 의 무결성 값 → (알고리즘, 기대 다이제스트 bytes)."""
    for item in (dist.get("integrity") or "").split():
        algo, _, b64 = item.partition("-")
        if algo in ("sha512", "sha384", "sha256"):
            return algo, base64.b64decode(b64)
    if dist.get("shasum"):
        return "sha1", bytes.fromhex(dist["shasum"])
    return None


def _pypi_digest(entry):
    sha = (entry.get("digests") or {}).get("sha256")
    return ("sha256", bytes.fromhex(sha)) if sha else None


def _check_digest(data, digest, url):
    if digest is None:
        return
    algo, want = digest
    if hashlib.new(algo, data).digest() != want:
        raise FetchError("무결성 불일치 (%s): %s — 레지스트리가 알려 준 해시와 받은 파일이 다름" % (algo, url))


def _cache_dir(ecosystem, name, version):
    """이름을 읽을 수 있게 줄이되 해시를 붙여, 다른 이름이 같은 폴더를 쓰지 않게 한다 (@a_b/c 와 @a/b_c)."""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip(".") or "_"
    key = "%s-%s" % (safe[:80], hashlib.sha256(name.encode("utf-8")).hexdigest()[:10])
    return os.path.join(store.home(), "src", ecosystem.lower(), key, version)


def package_source(ecosystem, name, version):
    """패키지 한 버전을 내려받아 풀고 (루트 경로, 건너뛴 항목) 을 돌려준다. 캐시함."""
    eco = ecosystem.lower()
    if not (VER_RE.match(version) and (NAME_RE if eco in ("npm", "pypi") else MAVEN_RE).match(name)):
        return _resolve(ecosystem, name, version)   # 형식 오류를 자세한 메시지로 낸다 (경로를 만들기 전에)
    dest = _cache_dir(ecosystem, name, version)
    marker = dest + ".ok"
    if os.path.exists(marker):
        with open(marker, encoding="utf-8") as f:
            return _strip_single_root(dest), json.load(f)
    url, kind, digest = _resolve(ecosystem, name, version)
    data = http(url, accept="*/*")
    _check_digest(data, digest, url)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    skipped = extract(data, dest, kind)
    with open(marker, "w", encoding="utf-8") as f:
        json.dump(skipped, f)
    return _strip_single_root(dest), skipped


# ------------------------------------------------------------------ GitHub API 디프 (clone 없이)
GH_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")


def github_diff(repo, new, old=None):
    """GitHub API 로 커밋 하나(부모 대비) 또는 old...new 비교의 unified diff 를 받는다. 비인증 시간당 60회."""
    repo = re.sub(r"^https://github\.com/|\.git$|/$", "", repo.strip())
    if not GH_REPO_RE.match(repo):
        raise ValueError("GitHub 저장소는 owner/name 형식: %s" % repo)
    for r in (new, old):
        if r is not None and not re.match(r"^[A-Za-z0-9._/+-]{1,200}$", r):
            raise ValueError("ref 형식이 아님: %s" % r)
    base = "https://api.github.com/repos/%s/" % repo
    url = base + ("compare/%s...%s" % (old, new) if old else "commits/%s" % new)
    return http(url, accept="application/vnd.github.diff").decode("utf-8", "replace")


# ------------------------------------------------------------------ git
REPO_RE = re.compile(r"^https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._~/-]+$")
REF_RE = re.compile(r"^[A-Za-z0-9._/+-]{1,200}$")


_FILTER_OFF = {}


def _git_env():
    env = dict(os.environ)
    env.update({"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "GIT_LFS_SKIP_SMUDGE": "1"})
    return env


def _filters_off():
    """사용자 git 설정에 정의된 필터(git-lfs 등)를 모두 끄는 -c 인자.

    받은 저장소의 .gitattributes 는 'filter=lfs' 처럼 사용자 전역 필터를 골라 부를 수 있다. git-lfs 라면
    저장소의 .lfsconfig 에 적힌 서버로 요청이 나간다. 분석에는 저장된 내용 그대로면 충분하다."""
    key = (os.environ.get("HOME"), os.environ.get("USERPROFILE"), os.environ.get("XDG_CONFIG_HOME"))
    if key not in _FILTER_OFF:
        p = subprocess.run(["git", "config", "--name-only", "--get-regexp", r"^filter\."], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_git_env())
        names = sorted({k.split(".", 1)[1].rsplit(".", 1)[0]
                        for k in p.stdout.decode("utf-8", "replace").split() if k.count(".") >= 2})
        args = []
        for n in names:
            args += ["-c", "filter.%s.smudge=" % n, "-c", "filter.%s.process=" % n,
                     "-c", "filter.%s.required=false" % n]
        _FILTER_OFF[key] = args
    return _FILTER_OFF[key]


def git(args, cwd=None, timeout=600):
    # stdin 은 MCP 의 JSON-RPC 통로이므로 git 에 넘기지 않는다; 자격 증명 창도 띄우지 않는다
    p = subprocess.run(["git", "-c", "core.quotepath=off", "-c", "protocol.file.allow=never"] + _filters_off() + args,
                       cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=timeout, env=_git_env())
    if p.returncode != 0:
        raise FetchError("git %s: %s" % (args[0], p.stderr.decode("utf-8", "replace").strip()[-600:]))
    return p.stdout


def git_repo(url):
    """부분 복제(blob 은 필요할 때만)한 bare 저장소 경로. 로컬 경로도 허용 (테스트·내 저장소)."""
    if os.path.isdir(url):
        return os.path.abspath(url)
    if url.startswith("github.com/") or url.startswith("gitlab.com/"):
        url = "https://" + url
    url = url.rstrip("/")
    if url.endswith(".git"):
        url = url[:-4]
    if not REPO_RE.match(url):
        raise ValueError("https 저장소 URL 이 아님: %s" % url)
    dest = os.path.join(store.home(), "git", hashlib.sha1(url.encode()).hexdigest()[:16] + ".git")
    if not os.path.isdir(dest):
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        git(["clone", "--bare", "--filter=blob:none", "--no-tags", "--", url + ".git", dest], timeout=1800)
    return dest


COMMIT_HINT = re.compile(r"secur|vulnerab|CVE-\d{4}-\d+|GHSA-|cwe|xss|csrf|ssrf|xxe|inject|travers|sanitiz|escap|"
                         r"prototype|redos|denial|dos\b|bypass|unsafe|untrusted|restrict|harden|disable|remove .*default|"
                         r"default.*(remove|disable)|limit|validat|\bauth(n|z|entication|orization)?\b|permission|leak|exposure", re.I)


def git_commits(repo, old_ref, new_ref, grep=None, limit=200):
    """old..new 사이 커밋 목록 (메시지 보안 힌트 점수 포함). blob 없이 커밋만 보므로 가볍다."""
    old, new = git_ensure(repo, old_ref), git_ensure(repo, new_ref)
    fmt = "%H%x1f%ad%x1f%an%x1f%s%x1f%b%x1e"
    args = ["log", "--no-merges", "--date=short", "--format=" + fmt, "%s..%s" % (old, new)]
    raw = git(args, cwd=repo, timeout=600).decode("utf-8", "replace")
    rx = re.compile(grep, re.I) if grep else None
    out = []
    for rec in raw.split("\x1e"):
        parts = rec.strip("\n").split("\x1f")
        if len(parts) < 5:
            continue
        sha, date, author, subject, body = parts
        text = subject + "\n" + body
        if rx and not rx.search(text):
            continue
        hints = sorted(set(m.group(0).lower() for m in COMMIT_HINT.finditer(text)))[:8]
        out.append({"commit": sha, "date": date, "author": author, "subject": subject[:200],
                    "body": body.strip()[:400], "hints": hints})
    out.sort(key=lambda c: -len(c["hints"]))
    return {"old": old, "new": new, "total": len(out), "commits": out[:limit]}


def git_ensure(repo, ref):
    """ref(태그·브랜치·커밋)를 가져와 커밋 해시로 돌려준다."""
    if not REF_RE.match(ref) or ref.startswith("-"):
        raise ValueError("ref 형식이 아님: %s" % ref)
    for cand in (ref, "refs/tags/" + ref):
        try:
            return git(["rev-parse", "--verify", "--quiet", cand + "^{commit}"], cwd=repo).decode().strip()
        except FetchError:
            pass
    if os.path.isdir(os.path.join(repo, "objects")) or os.path.isdir(os.path.join(repo, ".git")):
        for spec in ("refs/tags/%s:refs/tags/%s" % (ref, ref), ref):
            try:
                git(["fetch", "--filter=blob:none", "origin", spec], cwd=repo, timeout=900)
                return git(["rev-parse", "--verify", "FETCH_HEAD^{commit}"], cwd=repo).decode().strip()
            except FetchError:
                continue
    raise FetchError("ref 를 찾지 못함: %s" % ref)
