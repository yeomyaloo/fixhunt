# fixhunt

[![ci](https://github.com/yeomyaloo/fixhunt/actions/workflows/ci.yml/badge.svg)](https://github.com/yeomyaloo/fixhunt/actions/workflows/ci.yml)

오픈소스 **보안 패치 디프 분석**을 Claude 대화 안에서 하는 MCP 서버와 스킬입니다. 실제 CVE 7건 벤치마크에서 실제 수정 파일이 6건은 1위, 1건은 3위로 올라옵니다([정확도 벤치마크](#정확도-벤치마크)).

**바로 써보기 (설치 없음):** https://yeomyaloo.github.io/fixhunt/ — CVE·GHSA ID를 넣으면 OSV 권고를 조회하고, 수정 커밋이나 수정 직전·직후 패키지 버전을 비교해 보안 수정일 가능성이 높은 hunk부터 보여 줍니다. fixhunt 코드가 브라우저 안(Pyodide)에서 돌고, 조회는 브라우저에서 OSV·npm·PyPI·GitHub API로 바로 갑니다(중간 서버 없음). 받은 코드는 실행하지 않고 읽기만 합니다.
- 데모의 한계: Maven Central은 브라우저 호출(CORS)을 막아 Maven 패키지 비교는 안 됩니다(수정 커밋으로는 가능). GitHub API는 비인증 시간당 60회까지입니다. 파일 전체 읽기·grep·발견 기록·보고서는 MCP 서버판에서 Claude와 함께 씁니다.

- **CVE 분석:** 수정 패치를 받아 근본 원인을 설명합니다. 패치가 신고된 경로만 막고 옆 경로를 남겼는지(불완전 패치·변종)도 찾습니다.
- **몰래 고친 수정 찾기:** 두 릴리스 사이에서 권고(advisory) 없이 고쳐진 보안 수정을 찾습니다.
- **역할 분담:** 서버는 기계적인 일만 합니다. 소스 받기, 디프, hunk 점수 매기기, 기록이 서버 몫이고, 판단은 Claude가 합니다.
- **의존성:** Python 3.9 이상(CI에서 3.9·3.12 확인) 표준 라이브러리와 `git`만 있으면 됩니다. `pip install`이 필요 없습니다.

## 지원 소스

| 소스 | 방법 |
|---|---|
| npm, PyPI, Maven(sources jar) | 레지스트리에서 두 버전을 받아 디프 |
| git (GitHub, GitLab 등 https 주소, 로컬 저장소) | 두 ref 디프, 또는 커밋 하나 디프. blob 없이 부분 복제(`--filter=blob:none`)해서 큰 저장소도 가볍게 받음 |
| OSV.dev | CVE, GHSA, PYSEC ID로 영향받는 패키지·수정 버전·수정 커밋 조회. CVE 레코드에 패키지 정보가 없으면 GHSA 별칭을 따라감 |

## 설치

```bash
/plugin marketplace add yeomyaloo/fixhunt
/plugin install fixhunt@fixhunt
# 또는 MCP 서버만 (git clone https://github.com/yeomyaloo/fixhunt 후)
claude mcp add fixhunt -- /path/to/fixhunt/mcp/run
```

`mcp/run`(Windows는 `mcp/run.cmd`)이 동작하는 Python 3을 찾아 서버를 띄웁니다. Windows의 `python3` 스토어 바로가기는 건너뜁니다. Windows 10 + Claude Code 2.1에서 플러그인 설치 후 `claude mcp list`가 Connected로 나오는 것을 확인했습니다.

대화 예시:
> CVE-2021-44906 패치 분석하고, 우회할 수 있는 경로가 남아 있는지 봐 줘
>
> commons-text 1.9 → 1.10.0 사이 보안 수정 찾아 줘

## 도구

| 도구 | 하는 일 |
|---|---|
| `fh_advisory` | OSV 권고: 패키지, 영향·수정 버전, 수정 커밋 후보 |
| `fh_diff_package` | 레지스트리의 두 버전 디프 + hunk 순위 |
| `fh_diff_git` | git 두 ref, 또는 커밋 하나 디프 |
| `fh_commits` | 두 릴리스 사이 커밋 목록 (메시지에 보안 힌트가 많은 순). 릴리스 디프가 너무 클 때 수정 커밋으로 좁히는 용도 |
| `fh_overview` | 요약 + 점수 높은 hunk 목록. `focus`에 권고문 키워드를 주면 그 키워드가 나오는 hunk를 끌어올림 |
| `fh_get_hunks` | hunk 본문 |
| `fh_read_file` | 이전(old)·이후(new) 버전 파일 읽기 |
| `fh_grep` | 한쪽 버전 전체 검색. 같은 위험 패턴이 다른 경로에 남아 있는지 확인 |
| `fh_record_finding` / `fh_verify_finding` | 발견 기록 (근본 원인, 불완전 패치, 변종, 몰래 고친 수정) + 반대 입장에서 재검증 |
| `fh_list_findings` / `fh_list_diffs` / `fh_report` | 목록, 마크다운 보고서 |

## 정확도 벤치마크

푸시할 때와 매주 한 번, GitHub Actions가 실제 CVE 7건의 수정 전후 코드를 받아 실제 수정 파일(정답)이 점수 순위 몇 위에 오는지 확인합니다 (`tests/live/benchmark.py`). 결과 표는 [Actions](https://github.com/yeomyaloo/fixhunt/actions/workflows/ci.yml) 실행마다 Summary에 남습니다.

| 사례 | 방식 | 정답 순위 |
|---|---|---|
| minimist CVE-2021-44906 | npm 패키지 비교 / git 부분 복제 / GitHub API | 셋 다 1위 |
| urllib3 CVE-2023-43804 | PyPI 패키지 비교 | 1위 |
| Jinja2 CVE-2024-22195 | PyPI 패키지 비교 (30파일·hunk 51) | 1위 |
| Text4Shell CVE-2022-42889 | 수정 커밋 + focus `script\|dns\|url` | 3위 |
| requests CVE-2023-32681 | PyPI 패키지 비교 | 1위 (처음엔 3위 — 아래 참고) |

권고 조회(CVE → GHSA 별칭 → 패키지·수정 버전·수정 커밋)도 3건 함께 확인합니다. 순위는 2026-12 기준이며, 사례별 통과 기준(1·3·5위 안)은 돌리기 전에 정했습니다.

requests는 처음에 3위였습니다(변경 로그·테스트가 앞섬). 수정 코드는 `if username and password:` → `if not scheme.startswith('https') and username and password:` 처럼 **기존 조건문에 조건을 덧붙이는** 전형적인 패턴인데 점수 규칙이 이를 몰랐습니다. 특정 사례에 맞추지 않는 일반 규칙으로 고쳐 1위가 됐고, 나머지 6건 순위는 그대로입니다.
- 조건 강화 감지: 지워진 조건문을 그대로 품으면서 조건이 더 붙은 조건문
- 자격 증명·민감 헤더(`password`, `Authorization`, `Cookie` 등)와 전송 보안·스킴 확인 신호 추가
- 파이썬 `startswith`를 경로 이탈 검사로 잘못 세던 것 수정 (Java·JS `startsWith`만)
- 변경 로그 가중치 0.8 → 0.3: 수정 사실은 `changelog_hints`로 따로 보여 주므로 수정 코드보다 앞서지 않게

### 릴리스 전체 디프 사례

| 사례 | 결과 |
|---|---|
| minimist CVE-2021-44906 (npm 1.2.5 → 1.2.6) | 점수 1위 hunk가 실제 수정 위치(`isConstructorOrProto` 검사)였음 |
| Text4Shell CVE-2022-42889 (commons-text 1.9 → 1.10.0) | 릴리스 디프는 hunk 293개(1만 9천 줄)여서 점수만으로는 실제 수정이 50위 밖으로 밀림. `fh_commits`로 433개 커밋을 보면 수정 커밋 `b9b40b9`가 1위(3.5초). 그 커밋만 디프하면 hunk 40개로 줄고 `StringLookupFactory` 수정이 상위 5개에 들어옴 |

교훈: 점수는 **읽는 순서**일 뿐입니다. 기본값에서 위험한 기능을 빼는 식의 설계 변경은 키워드로 잡히지 않습니다. 그래서 스킬은 다음 순서를 따르게 되어 있습니다.
1. 권고 확인
2. 수정 커밋 찾기
3. 그 커밋만 디프
4. 주변 코드와 같은 패턴 검색

## 안전 (위협 모델)

fixhunt는 남이 만든 코드를 내려받아 푸는 도구라, 분석 대상이 곧 공격 입력이 될 수 있습니다. STRIDE로 위협 모델을 만들었고, 그 과정에서 실제 문제 7건을 찾아 테스트로 재현한 뒤 고쳤습니다. 전체는 [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)에 있습니다.

| 위협 | 대응 |
|---|---|
| 받는 도중 패키지 바꿔치기 | https만 쓰고, http로 가는 리다이렉트를 거부합니다. npm(sha512)과 PyPI(sha256) 해시를 대조합니다 |
| 조작한 압축이 폴더 밖에 쓰기 | `../`, 절대 경로, 링크, 장치 파일, Windows 드라이브·장치 이름(`C:`, `aux`)을 건너뜁니다. 크기 한도가 있습니다 |
| 받은 저장소가 내 git 설정을 이용 | 체크아웃할 때 사용자 git 필터(git-lfs 등)를 모두 끕니다. `protocol.file.allow=never`, ref 형식 검사, https 주소만 허용합니다 |
| git이 MCP를 멈춤 | git은 stdin을 받지 않고 자격 증명 창도 띄우지 않습니다 |
| 코드 속 지시문(프롬프트 인젝션) | 스킬과 서버 지침에 데이터로만 다루라고 명시했습니다. 보고서는 `.md` 파일에만 씁니다 |
| 미공개 우회 방법 노출 | 기록은 본인만 읽을 수 있습니다(0700/0600). 비공개 제보 경로로 알리도록 안내합니다 |
| 대상 코드 실행 | 설치·빌드·실행하지 않고 읽기만 합니다 |

남은 위험: 레지스트리 자체가 장악된 경우, Maven 해시 대조, 판정 이력 없음 등은 문서의 "남은 위험" 절에 적었습니다.

작업 폴더는 `~/.fixhunt`이고, `FIXHUNT_HOME` 환경 변수로 바꿀 수 있습니다.

## 테스트

```bash
python3 -m unittest discover -s tests -v   # 네트워크 없이 로컬 git 저장소로 검증
python3 tests/live/benchmark.py              # 네트워크 필요: 실제 CVE 정확도 벤치마크
```

## 한계

- 바이너리 패치 디프는 지원하지 않습니다. 그쪽은 BinDiff나 Ghidra 계열 도구의 영역입니다.
- 지원하는 레지스트리는 npm, PyPI, Maven입니다. 그 밖의 생태계는 git 저장소로 분석하세요.
- hunk 점수는 언어와 무관한 휴리스틱이라, 도메인 용어(예: 문자열 라이브러리의 `escape`)가 잡음이 될 수 있습니다.

## 라이선스

[MIT](LICENSE)
