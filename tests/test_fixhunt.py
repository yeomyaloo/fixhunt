# -*- coding: utf-8 -*-
"""네트워크 없이 도는 테스트: 로컬 git 저장소·폴더로 디프, 점수, 안전한 압축 해제, MCP 흐름을 확인한다.

  python -m unittest discover -s tests -v
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

TMP = tempfile.mkdtemp(prefix="fixhunt-test-")
os.environ["FIXHUNT_HOME"] = os.path.join(TMP, "home")

from fixhunt import diff, fetch, report, score, store  # noqa: E402

OLD_JS = """function setKey(obj, keys, value) {
  var o = obj;
  for (var i = 0; i < keys.length - 1; i++) {
    var key = keys[i];
    if (key === '__proto__') return;
    o = o[key] = o[key] || {};
  }
  o[keys[keys.length - 1]] = value;
}

function merge(target, src) {
  for (var k in src) {
    target[k] = src[k];
  }
}
module.exports = { setKey: setKey, merge: merge };
"""
NEW_JS = OLD_JS.replace("    if (key === '__proto__') return;\n",
                        "    if (key === '__proto__' || key === 'constructor') return;\n")
OLD_PY = "def serve(base, name):\n    return open(base + '/' + name).read()\n"
NEW_PY = ("import os\n\ndef serve(base, name):\n    path = os.path.realpath(os.path.join(base, name))\n"
          "    if not path.startswith(os.path.realpath(base) + os.sep):\n        raise PermissionError('traversal')\n"
          "    return open(path).read()\n")


def sh(args, cwd):
    subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def write(root, files):
    for p, c in files.items():
        full = os.path.join(root, p)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with io.open(full, "w", encoding="utf-8", newline="\n") as f:
            f.write(c)


def make_repo():
    repo = os.path.join(TMP, "repo")
    os.makedirs(repo)
    sh(["git", "init", "-q", "-b", "main"], repo)
    sh(["git", "config", "user.email", "t@example.com"], repo)
    sh(["git", "config", "user.name", "t"], repo)
    write(repo, {"lib/set.js": OLD_JS, "srv/files.py": OLD_PY, "README.md": "# demo\n", "CHANGELOG.md": "## 1.0.0\n"})
    sh(["git", "add", "-A"], repo)
    sh(["git", "commit", "-q", "-m", "v1"], repo)
    sh(["git", "tag", "v1.0.0"], repo)
    write(repo, {"lib/set.js": NEW_JS, "srv/files.py": NEW_PY, "README.md": "# demo\n\nUsage text changed.\n",
                 "CHANGELOG.md": "## 1.0.1\n- Fix prototype pollution via constructor (security)\n## 1.0.0\n",
                 "test/set.test.js": "test('constructor', () => { setKey({}, ['constructor','prototype','x'], 1) })\n"})
    sh(["git", "add", "-A"], repo)
    sh(["git", "commit", "-q", "-m", "fix"], repo)
    sh(["git", "tag", "v1.0.1"], repo)
    return repo


class FixhuntTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = make_repo()
        cls.d = diff.build({"type": "git", "repo": cls.repo, "old": "v1.0.0", "new": "v1.0.1"}, "demo fix")

    def test_ranking_puts_security_hunks_first(self):
        top = diff.overview(self.d, top=3)["top_hunks"]
        self.assertEqual({h["file"] for h in top[:2]}, {"lib/set.js", "srv/files.py"})
        readme = [h for h in self.d["hunks"] if h["file"] == "README.md"][0]
        self.assertLess(readme["score"], top[1]["score"])

    def test_file_kinds_and_changelog_hint(self):
        kinds = {f["path"]: f["kind"] for f in self.d["files"]}
        self.assertEqual(kinds["test/set.test.js"], "test")
        self.assertEqual(kinds["CHANGELOG.md"], "changelog")
        self.assertEqual(kinds["README.md"], "doc")
        self.assertTrue(any("prototype pollution" in h for h in self.d["changelog_hints"]))

    def test_single_commit_mode(self):
        d = diff.build({"type": "git", "repo": self.repo, "new": "v1.0.1"})
        self.assertEqual(d["stats"]["files"], self.d["stats"]["files"])

    def test_grep_finds_unpatched_sibling(self):
        # 패치는 setKey 만 고쳤고 merge() 의 같은 패턴은 남아 있다 → 불완전 패치 단서
        hits, _ = diff.side(self.d, "new").grep(r"target\[k\]\s*=")
        self.assertEqual([h["path"] for h in hits], ["lib/set.js"])
        self.assertIn("for (var k in src)", diff.side(self.d, "new").read("lib/set.js"))

    def test_dir_diff_matches_git_diff(self):
        a, b = os.path.join(TMP, "a"), os.path.join(TMP, "b")
        write(a, {"x/set.js": OLD_JS, "package-lock.json": "{}"})
        write(b, {"x/set.js": NEW_JS, "package-lock.json": "{\"a\":1}"})
        d = diff.build({"type": "dirs", "old": a, "new": b})
        self.assertEqual([f["path"] for f in d["files"]], ["x/set.js"])
        self.assertTrue(any("package-lock.json" in s for s in d["skipped"]))
        self.assertGreater(d["hunks"][0]["score"], 5)

    def test_findings_and_report(self):
        top = diff.overview(self.d)["top_hunks"][0]["id"]
        with self.assertRaises(ValueError):
            report.add_finding(self.d["id"], "incomplete_fix", "x", "too short")
        f = report.add_finding(self.d["id"], "incomplete_fix", "merge() 는 여전히 __proto__ 를 복사",
                               "lib/set.js merge() 의 for-in 루프가 키 검사 없이 target[k]=src[k] 로 복사한다.",
                               [top], ["lib/set.js:12"], "high")
        report.set_verdict(self.d["id"], f["id"], "likely", "JSON.parse 결과를 넘기면 __proto__ 키가 열거됨")
        md = report.to_markdown(self.d["id"])
        self.assertIn("불완전 패치", md)
        self.assertIn("```diff", md)

    def test_safe_extract_blocks_traversal_and_links(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, data in (("package/ok.js", b"ok"), ("../evil.js", b"x"), ("/abs.js", b"x")):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            ln = tarfile.TarInfo("package/link")
            ln.type = tarfile.SYMTYPE
            ln.linkname = "/etc/passwd"
            tf.addfile(ln)
        dest = os.path.join(TMP, "ex")
        skipped = fetch.extract(buf.getvalue(), dest, "tgz")
        self.assertTrue(os.path.isfile(os.path.join(dest, "package", "ok.js")))
        self.assertFalse(os.path.exists(os.path.join(TMP, "evil.js")))
        self.assertEqual(len(skipped), 3)

        zb = io.BytesIO()
        with zipfile.ZipFile(zb, "w") as zf:
            zf.writestr("a/../../zipslip.txt", "x")
            zf.writestr("a/fine.txt", "x")
        skipped = fetch.extract(zb.getvalue(), os.path.join(TMP, "ez"), "zip")
        self.assertEqual(len(skipped), 1)
        self.assertFalse(os.path.exists(os.path.join(TMP, "zipslip.txt")))

    def test_input_validation(self):
        with self.assertRaises(ValueError):
            fetch.git_repo("ssh://-oProxyCommand=calc/x")
        with self.assertRaises(ValueError):
            fetch.git_ensure(self.repo, "--upload-pack=calc")
        with self.assertRaises(ValueError):
            store.load_diff("../../etc/passwd")
        with self.assertRaises(ValueError):
            diff.side(self.d, "new").tree().read("../../../outside")
        with self.assertRaises(ValueError):
            fetch._resolve("npm", "x; rm -rf /", "1.0.0")

    def test_score_reasons_are_explained(self):
        s, reasons = score.score_hunk(["+    if (path.includes('..')) throw new Error('bad')", " ok"], "code")
        self.assertGreater(s, 5)
        self.assertTrue(any("경로" in r for r in reasons))

    def test_narrowed_condition_and_credentials(self):
        # 조건 강화 + 자격 증명 (requests CVE-2023-32681 형태): 변경 로그보다 앞서야 함
        fix = ["         username, password = None, None",
               "-        if username and password:",
               "+        if not scheme.startswith('https') and username and password:",
               '             headers["Proxy-Authorization"] = _basic_auth_str(username, password)']
        s, reasons = score.score_hunk(fix, "code")
        self.assertTrue(any("조건 추가" in r for r in reasons))
        self.assertTrue(any("자격 증명" in r for r in reasons))
        self.assertFalse(any("경로" in r for r in reasons))   # 파이썬 startswith 는 경로 검사로 보지 않음
        log = ["+**Security**", "+- Proxy-Authorization header leaked to destination; credentials exposure (CVE-2023-32681)",
               "+  users with proxy password in URL should rotate credentials"]
        self.assertGreater(s, score.score_hunk(log, "changelog")[0])
        # Java·JS 의 startsWith 경로 접두사 검사는 그대로 인정
        _, r2 = score.score_hunk(["+    if (!resolved.startsWith(base)) throw new Error('escape')"], "code")
        self.assertTrue(any("경로" in r for r in r2))
        # 조건이 완전히 바뀐 경우는 '조건 추가' 아님
        _, r3 = score.score_hunk(["-    if a:", "+    if b:"], "code")
        self.assertFalse(any("조건 추가" in r for r in r3))

    def test_mcp_stdio(self):
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "fh_diff_git", "arguments": {"repo": self.repo, "old_ref": "v1.0.0", "new_ref": "v1.0.1"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                 "params": {"name": "fh_get_hunks", "arguments": {"diff_id": self.d["id"], "limit": 1}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                 "params": {"name": "fh_read_file", "arguments": {"diff_id": self.d["id"], "side": "old", "path": "srv/files.py"}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                 "params": {"name": "fh_grep", "arguments": {"diff_id": self.d["id"], "pattern": "("}}}]
        p = subprocess.run([sys.executable, os.path.join(ROOT, "mcp", "server.py")],
                           input="".join(json.dumps(m) + "\n" for m in msgs).encode(),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ), timeout=120)
        r = [json.loads(l) for l in p.stdout.decode("utf-8").splitlines()]
        self.assertEqual([x["id"] for x in r], [1, 2, 3, 4, 5, 6])
        self.assertEqual(len(r[1]["result"]["tools"]), 13)
        ov = json.loads(r[2]["result"]["content"][0]["text"])
        self.assertIn(ov["top_hunks"][0]["file"], ("lib/set.js", "srv/files.py"))
        self.assertIn("diff", json.loads(r[3]["result"]["content"][0]["text"])["hunks"][0])
        self.assertIn("open(base", json.loads(r[4]["result"]["content"][0]["text"])["content"])
        self.assertTrue(r[5]["result"]["isError"])  # 잘못된 정규식은 도구 오류로 돌려줌


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
