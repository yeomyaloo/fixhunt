# -*- coding: utf-8 -*-
"""두 소스 트리의 디프를 만들고 hunk 단위로 점수를 매겨 저장한다."""
import difflib
import hashlib
import re
import time

from . import fetch, store
from .score import SKIP_RE, changelog_hints, file_kind, focus_score, score_hunk
from .sides import DirSide, GitSide

CONTEXT = 6
MAX_HUNK_LINES = 400
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)$")


# ------------------------------------------------------------------ 사이드 만들기
def sides_for(spec):
    if spec["type"] == "package":
        old_root, s1 = fetch.package_source(spec["ecosystem"], spec["name"], spec["old"])
        new_root, s2 = fetch.package_source(spec["ecosystem"], spec["name"], spec["new"])
        label = "%s %s" % (spec["ecosystem"], spec["name"])
        return (DirSide(old_root, "%s@%s" % (label, spec["old"])), DirSide(new_root, "%s@%s" % (label, spec["new"])),
                s1 + s2)
    if spec["type"] == "git":
        repo = fetch.git_repo(spec["repo"])
        new = fetch.git_ensure(repo, spec["new"])
        old = fetch.git_ensure(repo, spec["old"]) if spec.get("old") else \
            fetch.git(["rev-parse", new + "^"], cwd=repo).decode().strip()
        if not spec.get("old"):
            # 단일 커밋: 부모 커밋이 로컬에 없을 수 있어 한 번 더 확보
            old = fetch.git_ensure(repo, old)
        spec["old_commit"], spec["new_commit"] = old, new
        return GitSide(repo, old, "%s@%s" % (spec["repo"], old[:12])), GitSide(repo, new, "%s@%s" % (spec["repo"], new[:12])), []
    if spec["type"] == "dirs":
        return DirSide(spec["old"], spec["old"]), DirSide(spec["new"], spec["new"]), []
    raise ValueError("알 수 없는 spec: %r" % spec)


def side(diff, which):
    """저장된 diff 의 old/new 쪽을 다시 연다 (캐시 사용)."""
    spec = dict(diff["spec"])
    if spec["type"] == "github":
        raise ValueError("GitHub API 로 만든 디프는 전체 파일을 읽을 수 없음 — fh_diff_git 으로 다시 만드세요")
    if spec["type"] == "git":
        repo = fetch.git_repo(spec["repo"])
        c = spec["old_commit"] if which == "old" else spec["new_commit"]
        return GitSide(repo, c, c[:12])
    o, n, _ = sides_for(spec)
    return o if which == "old" else n


# ------------------------------------------------------------------ 유니파이드 디프
def _dir_unified(old, new):
    of, nf = set(old.files()), set(new.files())
    chunks, skipped = [], []
    for p in sorted(of | nf):
        if SKIP_RE.search(p):
            skipped.append(p + " (잠금·바이너리 파일)")
            continue
        a = old.read_bytes(p) if p in of else b""
        b = new.read_bytes(p) if p in nf else b""
        if a == b:
            continue
        if b"\0" in a[:8192] or b"\0" in b[:8192]:
            skipped.append(p + " (바이너리)")
            continue
        al = a.decode("utf-8", "replace").splitlines()
        bl = b.decode("utf-8", "replace").splitlines()
        if (al or bl) and max(len(x) for x in (al + bl)) > 2000 and len(al + bl) < 50:
            skipped.append(p + " (압축된 한 줄 코드)")
            continue
        lines = list(difflib.unified_diff(al, bl, "a/" + p if p in of else "/dev/null",
                                          "b/" + p if p in nf else "/dev/null", n=CONTEXT, lineterm=""))
        if lines:
            chunks.append("\n".join(lines))
    return "\n".join(chunks), skipped


def _git_unified(old, new):
    out = fetch.git(["diff", "-U%d" % CONTEXT, "--no-color", "--no-ext-diff", "-M", old.commit, new.commit],
                    cwd=old.repo, timeout=1800)
    return out.decode("utf-8", "replace"), []


def parse_unified(text):
    """[(path, status, [hunk(dict)])]"""
    files, cur, hunk = [], None, None
    pending_old = None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            cur = None
            continue
        if line.startswith("--- "):
            pending_old = line[4:].strip()
            continue
        if line.startswith("+++ ") and pending_old is not None:
            newp = line[4:].strip()
            oldp = pending_old
            pending_old = None
            strip = lambda s: s[2:] if s[:2] in ("a/", "b/") else s
            if newp == "/dev/null":
                path, status = strip(oldp), "deleted"
            elif oldp == "/dev/null":
                path, status = strip(newp), "added"
            else:
                path, status = strip(newp), "modified" if strip(oldp) == strip(newp) else "renamed"
            cur = {"path": path, "status": status, "old_path": strip(oldp), "hunks": []}
            files.append(cur)
            hunk = None
            continue
        m = HUNK_RE.match(line)
        if m and cur is not None:
            hunk = {"old_start": int(m.group(1)), "old_len": int(m.group(2) or 1),
                    "new_start": int(m.group(3)), "new_len": int(m.group(4) or 1),
                    "context": m.group(5).strip()[:200], "lines": []}
            cur["hunks"].append(hunk)
            continue
        if hunk is not None and line[:1] in ("+", "-", " ", "\\"):
            if line.startswith("\\"):
                continue
            hunk["lines"].append(line)
    return files


# ------------------------------------------------------------------ 만들기
def build(spec, title=None):
    if spec["type"] == "github":
        # git clone 없이 GitHub API 의 디프만 받는다 (가볍지만 전체 파일 읽기·grep 은 불가)
        text = fetch.github_diff(spec["repo"], spec["new"], spec.get("old"))
        old_label = "%s@%s" % (spec["repo"], spec["old"] if spec.get("old") else spec["new"][:12] + "^")
        new_label = "%s@%s" % (spec["repo"], spec["new"][:12])
        return _build_from_unified(spec, title, text, [], [], old_label, new_label)
    old, new, fetch_skipped = sides_for(spec)
    if isinstance(old, GitSide):
        text, skipped = _git_unified(old, new)
    else:
        text, skipped = _dir_unified(old, new)
    return _build_from_unified(spec, title, text, skipped, fetch_skipped, old.label, new.label)


def _build_from_unified(spec, title, text, skipped, fetch_skipped, old_label, new_label):
    files, hunks, hints = [], [], []
    n = 0
    for f in parse_unified(text):
        kind = file_kind(f["path"])
        if SKIP_RE.search(f["path"]):
            skipped.append(f["path"] + " (잠금·바이너리 파일)")
            continue
        entry = {"path": f["path"], "status": f["status"], "kind": kind, "added": 0, "removed": 0, "hunks": []}
        if f["status"] == "renamed":
            entry["old_path"] = f["old_path"]
        for h in f["hunks"]:
            n += 1
            add = sum(1 for l in h["lines"] if l.startswith("+"))
            rem = sum(1 for l in h["lines"] if l.startswith("-"))
            score, reasons = score_hunk(h["lines"], kind)
            if kind == "changelog":
                hints += changelog_hints(h["lines"])
            hid = "h%d" % n
            hunks.append({"id": hid, "file": f["path"], "kind": kind, "old_start": h["old_start"],
                          "old_len": h["old_len"], "new_start": h["new_start"], "new_len": h["new_len"],
                          "context": h["context"], "added": add, "removed": rem,
                          "score": score, "reasons": reasons,
                          "lines": h["lines"][:MAX_HUNK_LINES], "truncated": len(h["lines"]) > MAX_HUNK_LINES})
            entry["added"] += add
            entry["removed"] += rem
            entry["hunks"].append(hid)
        files.append(entry)
    for e in files:
        e["max_score"] = max([h["score"] for h in hunks if h["file"] == e["path"]] or [0])
    title = title or "%s → %s" % (old_label, new_label)
    raw_id = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "diff"
    digest = hashlib.sha1(repr(sorted((k, str(v)) for k, v in spec.items())).encode()).hexdigest()[:8]
    d = {"id": "%s-%s" % (raw_id, digest), "title": title, "spec": spec,
         "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
         "old": old_label, "new": new_label,
         "stats": {"files": len(files), "hunks": len(hunks),
                   "added": sum(f["added"] for f in files), "removed": sum(f["removed"] for f in files),
                   "by_kind": _count(f["kind"] for f in files)},
         "files": files, "hunks": hunks, "changelog_hints": hints[:50],
         "skipped": (skipped + ["압축 해제 중 건너뜀: " + s for s in fetch_skipped])[:200]}
    store.save_diff(d)
    return d


def _count(it):
    out = {}
    for x in it:
        out[x] = out.get(x, 0) + 1
    return out


def rank(d, focus=None, min_score=0.0):
    """hunk 순위. focus(정규식)를 주면 바뀐 코드 줄에 그 키워드가 나오는 hunk 를 끌어올린다."""
    rx = re.compile(focus, re.I) if focus else None
    out = []
    for h in d["hunks"]:
        if rx:
            bonus = focus_score(h["lines"], rx, h["kind"])
            if bonus:
                h = dict(h, score=round(h["score"] + bonus, 1), reasons=h["reasons"] + ["focus '%s' 일치" % focus])
        if h["score"] >= min_score:
            out.append(h)
    return sorted(out, key=lambda h: -h["score"])


def overview(d, top=15, min_score=0.1, focus=None):
    """MCP·CLI 용 요약: 통계, 점수 높은 hunk 목록(본문 제외), 변경 로그 힌트."""
    ranked = rank(d, focus, min_score)[:top]
    return {
        "diff_id": d["id"], "title": d["title"], "old": d["old"], "new": d["new"], "stats": d["stats"],
        "top_hunks": [{"id": h["id"], "file": h["file"], "kind": h["kind"], "new_line": h["new_start"],
                       "context": h["context"], "+": h["added"], "-": h["removed"], "score": h["score"],
                       "reasons": h["reasons"]} for h in ranked],
        "changelog_hints": d["changelog_hints"][:15],
        "code_files_changed": [f["path"] for f in d["files"] if f["kind"] == "code"][:60],
        "skipped_count": len(d["skipped"]),
        "focus": focus,
    }
