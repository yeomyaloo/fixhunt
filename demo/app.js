// fixhunt 브라우저 데모: fixhunt(Python)를 Pyodide 로 브라우저 안에서 실행한다.
// 외부 데이터(권고·소스·디프 줄)는 신뢰할 수 없으므로 화면에는 textContent 로만 넣는다.
"use strict";
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
const BASE = new URL("../", location.href);
const MODULES = ["__init__", "diff", "fetch", "report", "score", "sides", "store"];
const $ = s => document.querySelector(s);
let py = null;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}
function status(text, err) { const s = $("#status"); s.textContent = text; s.classList.toggle("err", !!err); }

async function src(rel) {
  const r = await fetch(new URL(rel, BASE), { cache: "no-cache" });
  if (!r.ok) throw new Error(rel + " 를 받지 못했습니다");
  return r.text();
}

const ready = (async () => {
  await new Promise((ok, fail) => {
    const s = el("script"); s.src = PYODIDE + "pyodide.js"; s.onload = ok;
    s.onerror = () => fail(new Error("Pyodide 를 받지 못했습니다 (네트워크 확인)"));
    document.head.append(s);
  });
  py = await loadPyodide({ indexURL: PYODIDE });
  py.FS.mkdirTree("/app/fixhunt"); py.FS.mkdirTree("/work");
  await Promise.all(MODULES.map(async m => py.FS.writeFile(`/app/fixhunt/${m}.py`, await src(`fixhunt/${m}.py`))));
  py.FS.writeFile("/app/fixhunt_web.py", await src("demo/fixhunt_web.py"));
  py.runPython(`import os, sys\nos.environ["FIXHUNT_HOME"] = "/work"\nsys.path.insert(0, "/app")\nimport fixhunt_web`);
  status("준비 완료 · 조회와 다운로드는 이 브라우저에서 OSV·npm·PyPI·GitHub 로 바로 갑니다. 받은 코드는 실행하지 않고 읽기만 합니다.");
})().catch(e => { status("데모를 시작하지 못했습니다: " + e.message, true); throw e; });

// Python 호출 (동기 XHR 을 쓰므로 화면이 잠깐 멈춘다 → 먼저 상태를 그린 뒤 실행)
async function call(fn, ...args) {
  await ready;
  await new Promise(r => setTimeout(r, 30));
  const out = JSON.parse(py.globals.get("fixhunt_web")[fn](...args));
  if (!out.ok) throw new Error(out.error);
  return out.data;
}

async function busy(btn, msg, work) {
  const buttons = document.querySelectorAll("button");
  buttons.forEach(b => { b.disabled = true; });
  status(msg);
  try { await work(); status("완료"); }
  catch (e) { status("실패: " + e.message, true); }
  finally { buttons.forEach(b => { b.disabled = false; }); }
}

// ------------------------------------------------------------- 권고
async function showAdvisory(vid) {
  const box = $("#adv");
  box.replaceChildren();
  await busy(null, `${vid} 권고 조회 중…`, async () => {
    const a = await call("advisory", vid);
    const d = el("div", "adv");
    d.append(el("h3", null, `${a.id}${a.looked_up_via ? `  (${a.looked_up_via})` : ""}`));
    if (a.summary) d.append(el("p", null, a.summary));
    if (a.aliases?.length) d.append(el("p", "muted small", "별칭: " + a.aliases.join(", ")));
    const ul = el("ul");
    for (const x of a.affected) {
      if (!x.name) continue;
      const fixed = x.ranges.flatMap(r => r.type !== "GIT" ? r.fixed : []);
      const li = el("li", null, `${x.ecosystem} ${x.name} — 수정 버전: ${fixed.join(", ") || "없음"}`);
      const eco = (x.ecosystem || "").toLowerCase();
      if (fixed.length && (eco === "npm" || eco === "pypi")) {
        for (const fx of fixed) {
          // OSV 의 영향 버전 목록은 정렬이 보장되지 않아, 수정 버전 바로 전 정식 릴리스를 레지스트리에서 찾는다
          const b = el("button", "ghost", `직전 버전 → ${fx} 비교`);
          b.onclick = async () => {
            let old;
            try { old = await call("prev_version", x.ecosystem, x.name, fx); }
            catch (e) { status("직전 버전을 찾지 못했습니다: " + e.message, true); return; }
            runPackage(x.ecosystem, x.name, old, fx, a.id);
          };
          li.append(" ", b);
        }
      } else if (eco === "maven") {
        li.append(el("span", "muted small", "  (Maven 소스는 브라우저에서 받을 수 없어 아래 수정 커밋으로 보세요)"));
      }
      ul.append(li);
    }
    d.append(el("strong", null, "영향받는 패키지"), ul);
    const gh = a.fix_commits.filter(c => c.host === "github.com" || /github\.com/.test(c.repo_url || ""));
    const cl = el("ul");
    for (const c of gh) {
      const repo = c.repo || c.repo_url.replace(/^https:\/\/github\.com\/|\.git$/g, "");
      const li = el("li", null, `${repo} @ ${c.commit.slice(0, 12)} `);
      const b = el("button", "ghost", "이 커밋 디프 보기");
      b.onclick = () => runGithub(repo, c.commit, "", a.id);
      li.append(b);
      cl.append(li);
    }
    d.append(el("strong", null, "수정 커밋 후보"), gh.length ? cl : el("p", "muted small", "권고에 GitHub 커밋 링크가 없습니다. 위 패키지 비교를 쓰거나, 저장소 태그로 직접 비교하세요."));
    box.append(d);
  });
}

// ------------------------------------------------------------- 디프
async function runPackage(eco, name, old, nw, vid) {
  await busy(null, `${eco} ${name} ${old}, ${nw} 소스를 받아 비교 중…`, async () => {
    const r = await call("diff_package", eco, name, old, nw);
    await showDiff(r.diff_id, vid);
  });
}
async function runGithub(repo, commit, base, vid) {
  await busy(null, `GitHub ${repo} 디프 받는 중…`, async () => {
    const r = await call("diff_github", repo, commit, base);
    await showDiff(r.diff_id, vid);
  });
}

async function showDiff(id, vid, focus = "") {
  const r = await call("ranked", id, focus, 25);
  const box = $("#result");
  box.replaceChildren();
  const card = el("section", "card");
  card.append(el("h2", null, `${r.old}  →  ${r.new}`));
  card.append(el("p", "stats muted", `파일 ${r.stats.files}개 · hunk ${r.stats.hunks}개 · +${r.stats.added} −${r.stats.removed}` +
    (vid ? ` · ${vid}` : "") + " · 점수 높은 순 25개"));
  const f = el("form", "row");
  const q = el("input"); q.placeholder = "focus 키워드 (정규식, 예: proto|constructor)"; q.value = focus;
  const b = el("button", null, "다시 정렬");
  f.append(q, b);
  f.onsubmit = e => { e.preventDefault(); busy(null, "다시 정렬 중…", () => showDiff(id, vid, q.value.trim())); };
  card.append(f);
  if (r.changelog_hints.length) {
    card.append(el("strong", null, "변경 로그에서 보안 관련 줄"));
    const ul = el("ul");
    r.changelog_hints.forEach(h => ul.append(el("li", "small", h)));
    card.append(ul);
  }
  for (const h of r.hunks) {
    const hk = el("div", "hunk");
    const hd = el("div", "hd");
    hd.append(el("span", "score" + (h.score >= 3 ? " hi" : ""), h.score),
      el("span", "file", `${h.file}:${h.new_start}`), el("span", "reasons", h.reasons.join(" · ")));
    const pre = el("pre", "code");
    for (const line of h.lines) pre.append(el("span", line[0] === "+" ? "a" : line[0] === "-" ? "d" : "", line));
    hk.append(hd, pre);
    card.append(hk);
  }
  if (!r.hunks.length) card.append(el("p", "muted", "바뀐 코드가 없습니다."));
  box.append(card);
  card.scrollIntoView({ behavior: "smooth" });
}

// ------------------------------------------------------------- 이벤트
$("#advForm").onsubmit = e => { e.preventDefault(); showAdvisory($("#vid").value.trim()); };
document.querySelectorAll("[data-ex]").forEach(a => a.onclick = async e => {
  e.preventDefault(); $("#vid").value = a.dataset.ex;
  await showAdvisory(a.dataset.ex);
  if (a.dataset.gh) {   // 권고에 커밋이 없는 예시: 알려진 저장소 태그로 비교하고 focus 로 좁힌다
    const [repo, nw, old, ...rest] = a.dataset.gh.split("|"); const focus = rest.join("|");
    Object.assign($("#repo"), { value: repo }); $("#commit").value = nw; $("#base").value = old;
    await busy(null, `GitHub ${repo} 디프 받는 중…`, async () => {
      const r = await call("diff_github", repo, nw, old);
      await showDiff(r.diff_id, a.dataset.ex, focus);
    });
  }
});
$("#pkgForm").onsubmit = e => { e.preventDefault(); runPackage($("#eco").value, $("#pkg").value.trim(), $("#vold").value.trim(), $("#vnew").value.trim()); };
$("#ghForm").onsubmit = e => { e.preventDefault(); runGithub($("#repo").value.trim(), $("#commit").value.trim(), $("#base").value.trim()); };
