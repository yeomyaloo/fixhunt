# -*- coding: utf-8 -*-
"""hunk 별 '보안 수정일 가능성' 점수. 언어 무관한 휴리스틱이며 판단 근거(reasons)를 함께 남긴다.

점수는 Claude 가 읽을 순서를 정하는 용도일 뿐, 그 자체로 취약점 판정이 아니다.
"""
import re

# (이름, 정규식, 추가된 줄 가중치, 삭제된 줄 가중치)
SIGNALS = [
    ("경로 정규화·이탈 방지", r"\.\.[/\\]|['\"`]\.\.['\"`]|normali[sz]e|canonical|realpath|getCanonicalPath|path\.resolve|abspath|commonpath|(?-i:startsWith)\(|zip.?slip|traversal", 3, 1),
    ("입력 검증·이스케이프", r"saniti[sz]|escape|encodeURI|htmlspecialchars|quote\(|validat|allow.?list|white.?list|deny.?list|black.?list", 3, 1),
    ("인증·인가", r"authori[sz]|authenticat|permission|isAdmin|hasRole|has_perm|@PreAuthorize|@Secured|access.?control|forbidden|unauthori[sz]ed|\b40[13]\b", 3, 1),
    ("CSRF·세션·토큰", r"csrf|xsrf|same.?site|session.?(id|fixation|cookie)|nonce|\bjwt\b|bearer|access.?token|verifySignature|signature.?verif", 2, 1),
    ("상수 시간 비교", r"timingSafeEqual|constant.?time|compare_digest|MessageDigest\.isEqual|hmac\.equal", 4, 0),
    ("SQL", r"prepareStatement|parameteri[sz]|executeQuery|\.raw\(|\bsql\b", 2, 2),
    ("명령 실행", r"Runtime\.getRuntime|ProcessBuilder|child_process|\bexec(Sync|File)?\(|spawn\(|shell\s*=\s*True|os\.system|popen", 2, 3),
    ("역직렬화", r"ObjectInputStream|readObject|deseriali[sz]|pickle|yaml\.(unsafe_)?load|safe_load|XMLDecoder|enableDefaultTyping|TypeNameHandling|polymorphic", 3, 3),
    ("코드 평가", r"\beval\(|new Function\(|vm\.run|ScriptEngine|SpEL|parseExpression|template\.render|__import__", 2, 3),
    ("프로토타입 오염", r"__proto__|constructor\.prototype|\bprototype\b|hasOwnProperty|Object\.create\(null\)|isPrototypePolluted", 4, 1),
    ("XML 외부 엔티티", r"DOCTYPE|external.?(general|parameter)?.?entit|FEATURE_SECURE_PROCESSING|disallow-doctype|resolve_entities|XMLInputFactory|DocumentBuilderFactory", 3, 1),
    ("자격 증명·민감 헤더", r"\bProxy-Authorization\b|\bAuthorization\b|\bSet-Cookie\b|\bCookie\b|\bpassword\b|\bpasswd\b|credential|\bsecret\b|api.?key|private.?key", 3, 1),
    ("전송 보안·스킴 확인", r"startswith\(\s*['\"]https|\bscheme\b|\bhttps?://|\btls\b|\bssl\b|verify\s*=|cert(ificate)?.?(verif|valid)|hostname.?verif", 2, 1),
    ("SSRF·리다이렉트", r"redirect|ssrf|isPrivate|loopback|169\.254|localhost|allowed.?hosts?|url\.parse|new URL\(|getHost\(", 2, 1),
    ("크기·횟수 제한 (DoS)", r"max(imum)?[_A-Z]?(size|length|depth|count|bytes|items)|limit|too (large|long|many)|overflow|recursion|timeout", 2, 0),
    ("정규식 (ReDoS)", r"RegExp\(|re\.compile|Pattern\.compile|regex", 1, 1),
    ("암호", r"\bmd5\b|\bsha1\b|\bDES\b|\bECB\b|SecureRandom|Math\.random|random\.random|secrets\.|crypto\.random|\bIV\b|padding", 2, 2),
    ("HTML·XSS", r"innerHTML|dangerouslySetInnerHTML|\|\s*safe\b|mark_safe|v-html|html\(|textContent|createTextNode", 2, 2),
    ("기본값 변경·기능 제한", r"\bDEFAULT_[A-Z_]+|default.?(lookups?|enabled|disabled|config|settings)|opt.?in\b|\bdisabl\w*|System\.getProperty|feature.?flag|insecure", 2, 1),
    ("보안 용어", r"security|vulnerab|\bCVE-\d|GHSA-|exploit|malicious|attack|inject|unsafe|untrusted|\bleak|expos(e|ure)", 2, 1),
]
COMPILED = [(n, re.compile(rx, re.I), a, d) for n, rx, a, d in SIGNALS]
# 주석·문서 줄: *, /*, //, #(전처리기 제외), <!--, --, 삼중 따옴표
COMMENT = re.compile(r"^\s*(\*|/\*|//|#(?!include|define|if)|<!--|--\s|\"\"\"|''')")
TERMS_ONLY = "보안 용어"
GUARD = re.compile(r"^\s*(if|elif|else if|unless|guard|when)\b.*|^\s*(assert|require|check|precondition)\w*\(", re.I)
BAIL = re.compile(r"\b(throw|raise|return|abort|reject|deny|exit|panic|continue|break)\b|res\.status\(4|HttpStatus\.(FORBIDDEN|BAD_REQUEST|UNAUTHORIZED)", re.I)


COND_RE = re.compile(r"^\s*(?:if|elif|else if|while|unless)\s*\(?(.*?)\)?\s*[:{]?\s*$", re.I)


def _cond(line):
    """조건문이면 조건 부분(공백 정리)만, 아니면 None."""
    m = COND_RE.match(line)
    return " ".join(m.group(1).split()) if m and m.group(1).strip() else None


def score_hunk(lines, file_kind):
    """lines: '+', '-', ' ' 로 시작하는 hunk 본문. (점수, 근거 목록) 반환."""
    added_all = [l[1:] for l in lines if l.startswith("+")]
    removed_all = [l[1:] for l in lines if l.startswith("-")]
    # 주석·javadoc 줄은 '보안 용어' 신호에만 쓴다 (문서 단어가 점수를 부풀리지 않게)
    added = [l for l in added_all if not COMMENT.match(l)]
    removed = [l for l in removed_all if not COMMENT.match(l)]
    score, reasons = 0.0, []
    for name, rx, wa, wd in COMPILED:
        src_a, src_d = (added_all, removed_all) if name == TERMS_ONLY else (added, removed)
        a = sum(1 for l in src_a if rx.search(l))
        d = sum(1 for l in src_d if rx.search(l))
        s = min(a, 3) * wa + min(d, 3) * wd
        if s:
            score += s
            reasons.append("%s (+%d/-%d줄)" % (name, a, d))
    # 새 가드: 조건문 + 바로 근처에 거부·중단
    guards = 0
    for i, l in enumerate(added):
        if GUARD.search(l) and any(BAIL.search(x) for x in added[i:i + 4]):
            guards += 1
    if guards:
        score += 3 * min(guards, 3)
        reasons.append("거부·중단하는 조건문 추가 %d개" % guards)
    # 조건 강화: 지워진 조건문을 그대로 품으면서 조건이 더 붙은 조건문 (예: if a: → if not https and a:)
    narrowed = 0
    for r in removed:
        rc = _cond(r)
        if rc and any(_cond(a) and rc in _cond(a) and _cond(a) != rc for a in added):
            narrowed += 1
    if narrowed:
        score += 3 * min(narrowed, 2)
        reasons.append("기존 조건문에 조건 추가 %d개" % narrowed)
    # 작고 집중된 변경일수록 수정 패치일 가능성이 높다; 거대한 리팩터링은 깎는다
    size = len(added) + len(removed)
    if not size and (added_all or removed_all):
        score *= 0.3
        if score:
            reasons.append("주석만 변경")
    elif score and size <= 12:
        score *= 1.3
    elif size > 40:
        # 신호가 쌓이기 쉬운 큰 hunk 는 크기에 비례해 깎는다 (100줄 ≈ 0.63, 300줄 ≈ 0.37)
        score *= (40.0 / size) ** 0.5
        if size > 120:
            reasons.append("큰 변경 (%d줄) — 새 기능·리팩터링일 수 있음" % size)
    mult = KIND_WEIGHT.get(file_kind, 1.0)
    if mult != 1.0 and score:
        reasons.append("%s 파일 (가중치 %.1f)" % (file_kind, mult))
    return round(score * mult, 1), reasons


TEST_RE = re.compile(r"(^|/)(tests?|__tests__|spec|specs|testdata|fixtures?)/|[._-](test|spec)\.[a-z]+$|Test\.java$|Tests?\.kt$|_test\.go$|^test_.*\.py$|/test_[^/]*\.py$", re.I)
DOC_RE = re.compile(r"\.(md|markdown|rst|txt|adoc)$|(^|/)docs?/|(^|/)README[^/]*$", re.I)
CHANGELOG_RE = re.compile(r"(^|/)(CHANGE(S|LOG)?|HISTORY|NEWS|RELEASE[-_]?NOTES)(\.[a-z]+)?$", re.I)
BUILD_RE = re.compile(r"(^|/)(package\.json|pom\.xml|build\.gradle(\.kts)?|setup\.(py|cfg)|pyproject\.toml|Cargo\.toml|go\.mod|\.github/.*|Makefile|tsconfig.*\.json)$", re.I)
GENERATED_RE = re.compile(r"\.min\.(js|css)$|(^|/)(dist|build|lib-cov|umd)/|\.map$", re.I)
SKIP_RE = re.compile(r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|composer\.lock|PKG-INFO|RECORD)$|\.(png|jpe?g|gif|ico|woff2?|ttf|eot|pdf|class|jar|so|dll|exe|pyc)$", re.I)


def file_kind(path):
    if CHANGELOG_RE.search(path):
        return "changelog"
    if TEST_RE.search(path):
        return "test"
    if DOC_RE.search(path):
        return "doc"
    if BUILD_RE.search(path):
        return "build"
    if GENERATED_RE.search(path):
        return "generated"
    return "code"


HINT_RE = re.compile(r"secur|vulnerab|CVE-\d{4}-\d+|GHSA-[a-z0-9-]+|xss|injection|travers|prototype pollution|ReDoS|denial of service|bypass|sanitiz|escap", re.I)


# 변경 로그는 수정 사실을 알려 주는 힌트(changelog_hints 로 따로 보여 줌)이지 수정 코드가 아니라서 코드보다 낮게
KIND_WEIGHT = {"code": 1.0, "build": 0.5, "changelog": 0.3, "test": 0.4, "doc": 0.2, "generated": 0.3}


def focus_score(lines, focus_rx, file_kind="code"):
    """분석자가 준 키워드(예: 권고문에 나온 기능 이름)가 바뀐 코드 줄에 몇 번 나오는지.
    테스트·문서에서 키워드가 많이 나와도 실제 수정 코드보다 앞서지 않게 파일 종류 가중치를 곱한다."""
    n = sum(1 for l in lines if l[:1] in "+-" and not COMMENT.match(l[1:]) and focus_rx.search(l[1:]))
    return round(min(n, 10) * 2.0 * KIND_WEIGHT.get(file_kind, 1.0), 1)


def changelog_hints(lines):
    return [l[1:].strip()[:300] for l in lines if l.startswith("+") and HINT_RE.search(l)]
