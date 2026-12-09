# -*- coding: utf-8 -*-
"""한쪽 버전의 소스 트리 (풀어 둔 폴더 또는 git 커밋)."""
import fnmatch
import os
import re

from . import store
from .fetch import git

MAX_READ = 2 * 1024 * 1024


def is_binary(data):
    return b"\0" in data[:8192]


class DirSide(object):
    def __init__(self, root, label):
        self.root = os.path.realpath(root)
        self.label = label

    def files(self):
        out = []
        for dp, dns, fns in os.walk(self.root):
            dns[:] = [d for d in dns if d not in (".git", "node_modules", "__pycache__")]
            for fn in fns:
                out.append(os.path.relpath(os.path.join(dp, fn), self.root).replace(os.sep, "/"))
        return sorted(out)

    def _real(self, path):
        real = os.path.realpath(os.path.join(self.root, *path.split("/")))
        if not (real == self.root or real.startswith(self.root + os.sep)):
            raise ValueError("트리 밖 경로: %s" % path)
        return real

    def read_bytes(self, path):
        real = self._real(path)
        if not os.path.isfile(real):
            return None
        with open(real, "rb") as f:
            return f.read(MAX_READ)

    def read(self, path):
        data = self.read_bytes(path)
        if data is None or is_binary(data):
            return None
        return data.decode("utf-8", "replace")

    def grep(self, pattern, glob=None, limit=200):
        rx = re.compile(pattern)
        hits = []
        for p in self.files():
            if glob and not fnmatch.fnmatch(p, glob):
                continue
            text = self.read(p)
            if text is None:
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hits.append({"path": p, "line": n, "text": line.strip()[:300]})
                    if len(hits) >= limit:
                        return hits, True
        return hits, False


class GitSide(object):
    """git 커밋. 파일 하나 읽기는 git show, grep 은 트리를 한 번 풀어서(일괄 fetch) 폴더로 처리."""

    def __init__(self, repo, commit, label):
        self.repo, self.commit, self.label = repo, commit, label
        self._dir = None

    def files(self):
        return sorted(git(["ls-tree", "-r", "--name-only", self.commit], cwd=self.repo)
                      .decode("utf-8", "replace").splitlines())

    def read_bytes(self, path):
        if path.startswith("-") or ":" in path.split("/")[0][:2]:
            raise ValueError("경로 형식이 아님")
        try:
            return git(["cat-file", "blob", "%s:%s" % (self.commit, path)], cwd=self.repo)[:MAX_READ]
        except Exception:
            return None

    def read(self, path):
        data = self.read_bytes(path)
        if data is None or is_binary(data):
            return None
        return data.decode("utf-8", "replace")

    def tree(self):
        if self._dir is None:
            dest = os.path.join(store.home(), "trees", self.commit)
            if not os.path.exists(dest + ".ok"):
                os.makedirs(dest, exist_ok=True)
                git(["--work-tree", dest, "checkout", self.commit, "--", "."], cwd=self.repo, timeout=1800)
                # checkout 은 인덱스를 바꾸므로 bare 저장소에서는 문제 없음; 표시 파일로 완료 기록
                open(dest + ".ok", "w").close()
            self._dir = DirSide(dest, self.label)
        return self._dir

    def grep(self, pattern, glob=None, limit=200):
        return self.tree().grep(pattern, glob, limit)
