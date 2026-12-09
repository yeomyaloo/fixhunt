# -*- coding: utf-8 -*-
"""작업 디렉터리 (FIXHUNT_HOME, 기본 ~/.fixhunt)."""
import io
import json
import os
import re

ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,120}$")


def home():
    return os.environ.get("FIXHUNT_HOME") or os.path.join(os.path.expanduser("~"), ".fixhunt")


def path(*parts):
    p = os.path.join(home(), *parts)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def check_id(i):
    if not ID_RE.match(i or ""):
        raise ValueError("잘못된 id: %r" % i)
    return i


def write_json(rel_parts, obj):
    p = path(*rel_parts)
    tmp = p + ".tmp"
    with io.open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)
    return p


def read_json(rel_parts):
    with io.open(os.path.join(home(), *rel_parts), encoding="utf-8") as f:
        return json.load(f)


def save_diff(d):
    write_json(("diffs", check_id(d["id"]) + ".json"), d)


def load_diff(diff_id):
    try:
        return read_json(("diffs", check_id(diff_id) + ".json"))
    except FileNotFoundError:
        raise ValueError("없는 diff_id: %s (fh_list_diffs 로 확인)" % diff_id)


def list_diffs():
    d = os.path.join(home(), "diffs")
    out = []
    if os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".json"):
                try:
                    x = read_json(("diffs", fn))
                except (ValueError, OSError):
                    continue
                out.append({"id": x["id"], "title": x["title"], "files": len(x["files"]),
                            "hunks": len(x["hunks"]), "created_at": x.get("created_at")})
    return out


def findings(diff_id):
    try:
        return read_json(("findings", check_id(diff_id) + ".json"))
    except FileNotFoundError:
        return []


def save_findings(diff_id, items):
    write_json(("findings", check_id(diff_id) + ".json"), items)
