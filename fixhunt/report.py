# -*- coding: utf-8 -*-
"""발견 기록과 마크다운 보고서."""
import io
import os
import time

from . import store


def write(diff_id, out_path):
    """보고서를 파일로 쓴다. .md 만 허용: 받은 코드 속 지시문에 넘어간 호출이 ~/.bashrc 같은 파일을
    덮어쓰지 못하게 한다 (보고서 본문에는 그 코드의 글이 섞여 들어간다)."""
    if not out_path.lower().endswith(".md"):
        raise ValueError("out_path 는 .md 파일이어야 합니다: %s" % out_path)
    out = os.path.abspath(os.path.expanduser(out_path))
    with io.open(out, "w", encoding="utf-8") as f:
        f.write(to_markdown(diff_id))
    return out

KINDS = {
    "root_cause": "근본 원인",
    "incomplete_fix": "불완전 패치 (우회 가능)",
    "variant": "같은 패턴의 다른 위치 (변종)",
    "silent_fix": "몰래 고친 보안 수정",
    "not_security": "보안 수정 아님",
}
VERDICTS = ("confirmed", "likely", "rejected")


def add_finding(diff_id, kind, title, detail, hunks=None, locations=None, severity=None):
    if kind not in KINDS:
        raise ValueError("kind 는 %s 중 하나" % ", ".join(KINDS))
    if len((detail or "").strip()) < 20:
        raise ValueError("detail 에 코드 근거(어느 파일·줄을 보고 왜 그렇게 판단했는지)를 적어야 합니다")
    d = store.load_diff(diff_id)
    known = {h["id"] for h in d["hunks"]}
    bad = [h for h in hunks or [] if h not in known]
    if bad:
        raise ValueError("없는 hunk id: %s" % ", ".join(bad))
    items = store.findings(diff_id)
    f = {"id": "F%d" % (len(items) + 1), "kind": kind, "title": title, "detail": detail,
         "hunks": hunks or [], "locations": locations or [], "severity": severity,
         "verdict": None, "verdict_note": None, "at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    items.append(f)
    store.save_findings(diff_id, items)
    return f


def set_verdict(diff_id, finding_id, verdict, note):
    if verdict not in VERDICTS:
        raise ValueError("verdict 는 confirmed / likely / rejected")
    if len((note or "").strip()) < 10:
        raise ValueError("note 에 재검증 근거를 적어야 합니다")
    items = store.findings(diff_id)
    for f in items:
        if f["id"] == finding_id:
            f["verdict"], f["verdict_note"] = verdict, note
            store.save_findings(diff_id, items)
            return f
    raise ValueError("없는 finding: %s" % finding_id)


def to_markdown(diff_id):
    d = store.load_diff(diff_id)
    items = store.findings(diff_id)
    hunk = {h["id"]: h for h in d["hunks"]}
    s = d["stats"]
    out = ["# 패치 분석: %s" % d["title"], "",
           "- 이전: `%s`" % d["old"], "- 이후: `%s`" % d["new"],
           "- 변경: 파일 %d개, hunk %d개, +%d/-%d줄 (%s)" % (
               s["files"], s["hunks"], s["added"], s["removed"],
               ", ".join("%s %d" % kv for kv in sorted(s["by_kind"].items()))),
           "- 분석: fixhunt (점수는 읽는 순서용 휴리스틱, 판단은 분석자)", ""]
    if d["changelog_hints"]:
        out += ["## 변경 로그의 보안 관련 문구", ""] + ["- %s" % h for h in d["changelog_hints"][:20]] + [""]
    out += ["## 발견", ""]
    shown = [f for f in items if f["verdict"] != "rejected"]
    if not shown:
        out.append("기록된 발견 없음.")
    for f in shown:
        out += ["### %s. [%s] %s" % (f["id"], KINDS[f["kind"]], f["title"]), ""]
        if f.get("severity"):
            out.append("- 심각도(분석자 추정): %s" % f["severity"])
        out.append("- 재검증: %s%s" % (f["verdict"] or "미검증", " — " + f["verdict_note"] if f["verdict_note"] else ""))
        if f["locations"]:
            out.append("- 위치: " + ", ".join("`%s`" % l for l in f["locations"]))
        out += ["", f["detail"], ""]
        for hid in f["hunks"]:
            h = hunk.get(hid)
            if h:
                out += ["`%s` %s (새 버전 %d행)" % (hid, h["file"], h["new_start"]), "", "```diff"] + \
                       h["lines"][:80] + (["... (생략)"] if len(h["lines"]) > 80 else []) + ["```", ""]
    rejected = [f for f in items if f["verdict"] == "rejected"]
    if rejected:
        out += ["## 재검증에서 기각된 후보", ""] + ["- %s %s — %s" % (f["id"], f["title"], f["verdict_note"]) for f in rejected]
    return "\n".join(out) + "\n"
