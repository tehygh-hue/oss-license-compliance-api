# Open-Source License Compliance & Copyleft Risk Audit API

**Track 3 — 해외 마이크로 B2B·개발자용 유료 API (API.market / RapidAPI / Zyla) 12호 실물.**

무인증 공식 공개 API **`api.deps.dev`**(Google Open Source Insights — 라이선스·버전·의존성 그래프)와
**`registry.npmjs.org`**, **`pypi.org`** JSON API를 이용해 패키지의 **오픈소스 라이선스·카피레프트 위험**을
실시간 분류·점수화하는 REST API / MCP 툴이다. 보안 취약점(3호 OSV/KEV/EPSS)·EOL(10호)과 달리, 12호는
**라이선스 분류(퍼미시브 / 약·강·네트워크 카피레프트 / 소스 공개 제한 / 미확인), `commercial_safe` 정책 판정,
의무사항(`obligations`), 상업적 이용 가능 여부, deprecated/폐기 상태, 의존성 트리 전이 라이선스 충돌** 전용이다.

> Informational only — **not legal advice**. Independent service, not affiliated with Google (deps.dev), npm or the Python Packaging Authority.

## 라이브 서비스 · 배포 상태 (2026-12-25)

| 항목 | 값 |
| --- | --- |
| Base URL | https://oss-license-compliance-api.onrender.com |
| 헬스 체크 | https://oss-license-compliance-api.onrender.com/health — HTTP 200 `{"status":"ok", ...}` (2026-12-25 실측) |
| 문서 / OpenAPI | https://oss-license-compliance-api.onrender.com/docs · https://oss-license-compliance-api.onrender.com/openapi.json (저장소 `docs/openapi.json`이 정본 · 2026-12-25 갱신, 다음 Render 배포 후 라이브 `/openapi.json`에 반영) |
| API.market | https://api.market/store/workflowrefugee/oss-license-compliance — **In Review** (2026-12-24 재제출 · 승인 전에는 404) |
| MCP 엔드포인트 | https://prod.api.market/api/mcp/workflowrefugee/oss-license-compliance (API.market 승인 후 활성) |
| 카탈로그(허브) | https://tehygh-hue.github.io/b2b-api-mcp-hub/#oss-license-compliance |

### 빠른 실행 (라이브)

```bash
curl -s "https://oss-license-compliance-api.onrender.com/v1/license-check?ecosystem=npm&package=express&version=4.19.2"
```

위 Render URL로 직접 호출하면 인증 헤더 없이 동작한다(2026-12-25 실측). API.market 게이트웨이 경유 시에는 API.market 대시보드가 알려준 인증 헤더를 붙인다.

### 요금제 (API.market, 2026-12-24 기준)

| 플랜 | 가격 | 호출 한도 | 초과 처리 | 대상 |
| --- | --- | --- | --- | --- |
| **Free trial** | $0 | 50 calls / 7일 | HARD — 초과 호출 없음 | 평가용, 엔드포인트 5개 전부 |
| **Pro** | $19 / mo | 1,000 calls / mo | HARD | Weekly dependency audits, CI jobs, Slack bots |
| **Ultra** | $49 / mo | 5,000 calls / mo | HARD | Daily agent polling, full transitive scans, multi-repo audits |

RapidAPI 리스팅 초안(`RAPIDAPI_LISTING.md`)의 사다리는 별도다: Free 20/mo · Pro $19/mo 1,000 · Ultra $49/mo 5,000 (아직 미제출).

## 엔드포인트

| Method | Path | operationId (MCP 툴명) | 설명 |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | 헬스 체크 |
| GET | `/`, `/openapi.json`, `/docs` | `service_index` / — | 서비스 인덱스(+카테고리 분류·스코어링 모델) / OpenAPI 3.1 스키마 / Swagger UI |
| GET | `/v1/license-check` | `oss_license_check` | 패키지 버전 하나의 라이선스 분류·`license_risk_score`(0~100)·`commercial_safe`·`obligations`·`reasons` |
| GET | `/v1/audit-dependencies` | `oss_license_audit` | 의존성 최대 40개 일괄 감사 → 리스크순 정렬 + CI/CD 게이트(`ci_should_fail`, `ci_exit_code`, `ci_reasons[]`, `policy_violations[]`) |
| GET | `/v1/transitive-scan` | `oss_transitive_license_scan` | 단일 패키지의 전이 의존성 트리(최대 150노드)에서 카피레프트·미확인 라이선스·충돌 검출 |

모든 비즈니스 엔드포인트는 **GET + 쿼리 파라미터**(평문 JSON 응답). 모든 응답은 공통 봉투:
`api_version`, `service`, `endpoint`, `request_id`, `generated_at`, `query`, 결과, `disclaimer`.

### 지원 생태계 (`ecosystem`)

`npm` · `pypi` · `go` · `maven` · `cargo` · `nuget`

- npm 스코프 허용: `@fortawesome/fontawesome-free`
- maven 좌표: `org.apache.commons:commons-lang3` (`groupId:artifactId`)
- go 모듈 경로: `github.com/gin-gonic/gin` (버전은 `version` 파라미터로 `v1.12.0`)
- 버전은 **정확한 버전**만 허용 (`4.19.2`, `v1.12.0`, `13.0.4`). 범위(`^4.19.0`)는 422.
- `version`을 생략하면 deps.dev 패키지 레코드의 `isDefault` 버전(=최신 릴리스)을 쓴다 (`version_resolution: "latest"`, `requested_version: null`).

### `GET /v1/license-check` 주요 파라미터

| 파라미터 | 기본 | 설명 |
| --- | --- | --- |
| `ecosystem` (필수) | — | `npm`, `pypi`, `go`, `maven`, `cargo`, `nuget` |
| `package` (필수) | — | 패키지명(위 문법) |
| `version` | 최신 | 정확한 버전. 생략 시 최신 릴리스 |
| `policy` | `commercial_saas` | `commercial_saas` · `permissive_only` · `internal_only` |
| `include_transitive` | false | true면 의존성 트리 요약(`transitive`: 노드 수, 최악 카테고리, 충돌 여부, 상위 10개 리스크 노드)을 함께 반환 |

응답 주요 필드: `spdx_licenses[]`, `selected_spdx_licenses[]`, `effective_license`, `license_expression`,
`category`, `category_description`, `license_risk_score`, `risk_band`, `commercial_safe`,
`obligations[]`, `reasons[]`, `risk_components`, `dual_license_elected`, `deprecated`, `deprecated_reason`,
`license_source`, `licenses_declared_by_deps_dev`, `supplemental{metadata, errors}`, `evidence{source_urls}`,
`policy`, `policy_description`, `disclaimer`.

### `GET /v1/audit-dependencies` 주요 파라미터

| 파라미터 | 기본 | 설명 |
| --- | --- | --- |
| `dependencies` (필수) | — | 쉼표/줄바꿈 구분 `ecosystem:package[@version]` 최대 **40개**. 예: `npm:express@4.19.2,pypi:requests,npm:@scope/name@1.0.0,maven:org.apache.commons:commons-lang3@3.12.0` |
| `policy` | `commercial_saas` | 정책 |
| `fail_on_categories` | 정책별 기본값 | 게이트를 실패시킬 카테고리 CSV. 생략 = 그 정책에서 `commercial_safe=false`인 카테고리 전부. 빈 문자열 = 카테고리 게이트 비활성. 예: `STRONG_COPYLEFT,NETWORK_COPYLEFT` |
| `fail_on_lookup_error` | true | true면 조회 실패 항목도 게이트 실패 |

- 응답: `ci_should_fail`(bool), `ci_exit_code`(0/1), `ci_reasons[]`, `ci_gate`(에코), `summary`(`total`, `ok`, `errors`,
  `duplicates_removed`, `by_category`, `by_risk_band`, `commercial_safe_count`, `not_commercial_safe_count`,
  `deprecated_count`, `max_risk_score`, `mean_risk_score`, `worst_item`), `policy_violations[]`,
  `items[]`(리스크 점수 내림차순, 각 항목은 `/v1/license-check` 전체 평가), `warnings[]`.
- **항목별 실패 격리**: 없는 패키지·버전(404)이나 업스트림 오류(5xx/타임아웃)는 배치 전체를 실패시키지 않고
  해당 항목만 `status: "error"`, `error_type: "not_found" | "upstream_error"`, `category: "UNKNOWN"`,
  `license_risk_score: null`로 표시한다.
- 형식 오류(`ecosystem:package` 누락, 잘못된 버전, 41개 초과)는 422.

### `GET /v1/transitive-scan` 주요 파라미터

| 파라미터 | 기본 | 설명 |
| --- | --- | --- |
| `ecosystem` (필수) | — | 생태계 |
| `package` (필수) | — | 루트 패키지 |
| `version` | 최신 | 루트의 정확한 버전 |
| `policy` | `commercial_saas` | 정책 |
| `max_nodes` | 150 | 스캔 노드 상한 (1~150). SELF → DIRECT → INDIRECT 순으로 잘라 `truncated`·`total_nodes_in_graph`로 알림 |
| `fail_on_categories` | 정책별 기본값 | `/v1/audit-dependencies`와 동일 규칙 |
| `fail_on_lookup_error` | true | 노드 라이선스 조회 실패도 게이트 실패로 |

- deps.dev 의존성 그래프(`/v3/systems/{system}/packages/{pkg}/versions/{version}:dependencies`)의 모든 노드를 돌며
  라이선스를 조회하고(`api.deps.dev` 버전 레코드), 노드별 `category`·`license_risk_score`·`commercial_safe`·`effective_license`
  를 반환한다. **deps.dev 그래프는 npm·PyPI 패키지에만 제공**된다 — 다른 생태계는 HTTP 200 + `graph_available: false` +
  루트 평가만.
- `findings[]` 유형: `NETWORK_COPYLEFT_IN_TREE`(high) · `STRONG_COPYLEFT_IN_TREE`(루트가 퍼미시브면 high) ·
  `SOURCE_AVAILABLE_IN_TREE`(high) · `WEAK_COPYLEFT_IN_TREE`(low) · `UNKNOWN_LICENSE_IN_TREE`(medium) ·
  `COPYLEFT_LICENSE_MIX`(GPL-2.0-only + GPL-3.0-only 동시 존재 → critical) · `DEPRECATED_DEPENDENCY`(low) ·
  `LOOKUP_ERROR`(low).
- `transitive_license_conflict`: `severity`가 `high` 또는 `critical`인 finding이 하나라도 있으면 true.
- 트리 지표: `tree_risk_score`(노드 최고 점수), `tree_risk_band`, `worst_category`, `commercial_safe`(모든 노드가 조회 성공 +
  정책 안전), `summary`(`by_category`, `by_relation`, `copyleft_nodes`, `strong_copyleft_nodes`, `network_copyleft_nodes`,
  `weak_copyleft_nodes`, `proprietary_source_available_nodes`, `unknown_license_nodes`, `deprecated_nodes`, `lookup_errors`,
  `commercial_safe_nodes`, `not_commercial_safe_nodes`, `max_node_risk_score`, `mean_node_risk_score`, `findings_count`).
- CI 게이트도 동일하게 제공: `ci_should_fail`, `ci_exit_code`, `ci_reasons[]`, `violations[]`, `ci_gate`.
- `nodes[]`는 리스크 점수 내림차순. 의무사항은 트리 전체에서 중복 제거해 `obligations[]`로 집계.
- 오프라인 모의 테스트로 확인한 노드 한도 예: `npm:express@4.19.2` → 71노드(SELF 1 / DIRECT 31 / INDIRECT 39),
  `pypi:requests@2.31.0` → 5노드(certifi MPL-2.0 약한 카피레프트 검출).

## `license_risk_score` 산출 로직 (v1.0, 결정적·감사 가능)

```
license_risk_score = clamp(0, 100, base_category_risk + policy_modifier + deprecated_penalty + multi_license_penalty)
```

| 구성 요소 | 값 |
| --- | --- |
| `base_category_risk` | PERMISSIVE 0 · WEAK_COPYLEFT 30 · STRONG_COPYLEFT 55 · UNKNOWN 50 · PROPRIETARY_SOURCE_AVAILABLE 70 · NETWORK_COPYLEFT 85 |
| `policy_modifier` | 아래 정책표 |
| `deprecated_penalty` | 버전이 deprecated/unlisted/yanked면 **+15** (deps.dev + npm `deprecated` + PyPI `yanked`) |
| `multi_license_penalty` | 라이선스 조건이 2개 이상 함께 적용(AND)되면 **+5** |

| 카테고리 | commercial_saas | permissive_only | internal_only | commercial_safe (commercial_saas / permissive_only / internal_only) |
| --- | --- | --- | --- | --- |
| PERMISSIVE | 0 | 0 | 0 | ✅ / ✅ / ✅ |
| WEAK_COPYLEFT | +10 → 40 | +30 → 60 | −15 → 15 | ✅ / ❌ / ✅ |
| STRONG_COPYLEFT | +10 → 65 | +35 → 90 | −20 → 35 | ❌ / ❌ / ✅ |
| NETWORK_COPYLEFT | +10 → 95 | +15 → 100 | +10 → 95 | ❌ / ❌ / ❌ |
| PROPRIETARY_SOURCE_AVAILABLE | +10 → 80 | +30 → 100 | +15 → 85 | ❌ / ❌ / ❌ |
| UNKNOWN | +15 → 65 | +35 → 85 | +20 → 70 | ❌ / ❌ / ❌ |

`risk_band`: `critical` 80–100 · `high` 60–79 · `medium` 40–59 · `low` 20–39 · `minimal` 0–19.

- **OR 이중 라이선스**: 제한이 가장 적은 대안을 선택한다 — `GPL-3.0-or-later OR MIT` → `MIT`(PERMISSIVE, 0점),
  `AGPL-3.0-only OR Commercial` → `PROPRIETARY_SOURCE_AVAILABLE`. 선택한 라이선스는 `effective_license`, 전체 선언은 `spdx_licenses`.
- **AND 결합**: 가장 제한적인 카테고리가 이기고 의무사항이 합쳐진다 (`Apache-2.0 AND GPL-3.0-only` → STRONG_COPYLEFT).
  레지스트리가 라이선스 항목을 여러 개 나열하면 보수적으로 AND로 본다 (`AGPL-3.0`, `CC-BY-4.0`, `MIT` → NETWORK_COPYLEFT +5).
- **WITH 예외**: `GPL-2.0-only WITH Classpath-exception-2.0` → WEAK_COPYLEFT로 완화, `Apache-2.0 WITH LLVM-exception` → PERMISSIVE 유지.
- **non-standard 보강**: deps.dev가 `non-standard`/빈 값이면 npm `license` 필드, PyPI `license_expression` → 라이선스 classifier
  → 짧은 라이선스 문구 추론 순으로 해석한다 (예: PyMuPDF `Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License`
  → `AGPL-3.0-or-later`, `license_source: "pypi.org license text (inferred)"`).

### 카테고리 정의

| 카테고리 | 대표 라이선스 | 의미 |
| --- | --- | --- |
| `PERMISSIVE` | MIT, Apache-2.0, BSD-2/3-Clause, ISC, 0BSD, Unlicense, CC0, CC-BY-4.0, OFL-1.1, BSL-1.0(Boost), PSF-2.0, Zlib | 고지만 하면 자유롭게 상업적 사용 |
| `WEAK_COPYLEFT` | LGPL-2.1/3.0, MPL-2.0, EPL-1.0/2.0, CDDL-1.0/1.1, CPL, IPL, MS-RL | 라이선스 파일 단위/라이브러리 단위 카피레프트 — 수정한 파일 소스 공개, 링크·동적 사용 허용 |
| `STRONG_COPYLEFT` | GPL-2.0/3.0, EUPL-1.1/1.2, OSL-3.0, CC-BY-SA, APSL-2.0, Sleepycat | 파생물 배포 시 동일 라이선스 + 전체 소스 제공 |
| `NETWORK_COPYLEFT` | AGPL-3.0, SSPL-1.0, RPL, CPAL | 네트워크로 제공하는 순간 소스 공개 의무 (SaaS에서 치명적) |
| `PROPRIETARY_SOURCE_AVAILABLE` | BUSL-1.1, Elastic-2.0, Commons-Clause, PolyForm, FSL, CC-BY-NC, UNLICENSED, Proprietary | 소스는 공개돼도 상업·프로덕션 사용 제한 — 라이선스 계약 필요 |
| `UNKNOWN` | non-standard, 빈 값, LicenseRef-*, 라이선스 없음 | 수동 법무 검토 필요 |

### `obligations[]` 예시

- MIT → `Retain the copyright notice and MIT permission notice for MIT in all copies or substantial portions.`
- Apache-2.0 → `Keep the Apache-2.0 LICENSE text and any NOTICE file ...; state significant changes ...`
- LGPL-2.1-only → `LGPL (...): allow recipients to replace or relink a modified version of the library ...`
- GPL-3.0-or-later → `STRONG_COPYLEFT (...): if you distribute a derivative work, license the whole work under ... and provide the complete corresponding source code.`
- AGPL-3.0-or-later → `AGPL (...): users who interact with the software over a network must be offered the complete corresponding source code ...`
- BUSL-1.1 → `Source-available / proprietary license (...): production or commercial use requires a separate license ...`
- UNKNOWN → `License could not be identified (...) — obtain the license from the package source and review it with legal counsel before use.`

## 로컬 실행

```bash
pip install -r requirements-dev.txt
uvicorn app.main:app --reload --port 8000
# Swagger: http://localhost:8000/docs  ·  OpenAPI: http://localhost:8000/openapi.json

python -m pytest -q                 # 오프라인 모의 + 라이브 스모크 (전체)
python -m pytest -q -m "not live"   # 오프라인만 (네트워크 불필요)
python -m pytest -q -m live         # 라이브 스모크만 (실제 api.deps.dev / npm / PyPI)
python scripts/build_docs.py        # docs/openapi.json + docs/SAMPLE_OUTPUT.md 재생성 (라이브)
python scripts/capture_fixtures.py  # tests/fixtures/ 재캡처 (라이브)
```

## 배포 (무료)

### Render

`render.yaml` 그대로 Blueprint 배포 → 서비스명 `oss-license-compliance-api`, 헬스체크 `GET /health`.
Singapore 리전, free plan, `uvicorn app.main:app --host 0.0.0.0 --port $PORT`.

### Docker

```bash
docker build -t oss-license-compliance-api .
docker run -p 8000:8000 -e PORT=8000 oss-license-compliance-api
```

### 환경변수

| 변수 | 기본 | 설명 |
| --- | --- | --- |
| `RAPIDAPI_PROXY_SECRET` | 미설정 | 설정하면 비즈니스 엔드포인트가 `X-RapidAPI-Proxy-Secret` 헤더를 요구(불일치 시 401). 미설정이면 검사 비활성. `/health`는 항상 열림 |
| `CACHE_TTL_SECONDS` | `300` | deps.dev / npm / PyPI 응답 인프로세스 TTL 캐시(초). 0이면 비활성 |
| `PORT` | `8000` | uvicorn 포트 |

## 마켓플레이스 등록

- **API.market** (**In Review**, 2026-12-24 재제출): `API_MARKET_LISTING.md` + `docs/openapi.json` 업로드 (Free trial $0 50 calls / 7일 HARD · Pro $19 1,000/mo · Ultra $49 5,000/mo).
  OpenAPI의 `operationId`가 MCP 툴명(`oss_license_check`, `oss_license_audit`, `oss_transitive_license_scan`, `health_check`)이 된다.
- **RapidAPI**: `RAPIDAPI_LISTING.md` + `docs/openapi.json` Import, Secret Headers에 `X-RapidAPI-Proxy-Secret` 등록.

## 소스·한계 (정직 고지)

- 데이터 소스(전부 무인증·무료): `api.deps.dev/v3` (라이선스·버전·의존성 그래프), `registry.npmjs.org/{pkg}/{version}`,
  `pypi.org/pypi/{pkg}/{version}/json`. 5분 TTL 인프로세스 캐시, 429/5xx는 3회 백오프 재시도, 404는 패키지 없음으로 처리.
- **법률 자문이 아니다.** 분류·점수·정책 판정은 공개 레지스트리 메타데이터 기반의 결정적 휴리스틱이며, 이중 라이선스·커스텀 예외·
  버전별 라이선스 변경·번들된 서드파티 코드 때문에 불완전할 수 있다. 배포·조달·M&A 판단 전에는 변호사·법무 검토를 받아라.
- deps.dev 의존성 그래프는 npm·PyPI에만 제공된다 (`graph_available: false`인 경우 루트만 평가).
- 전이 스캔 노드는 deps.dev 라이선스 목록만으로 판정한다(노드별 npm/PyPI 레지스트리 보강 호출은 하지 않음 — 루트만 보강).
- 라이선스 식별자는 SPDX 표 + 별칭/자유서식 테이블로 정규화한다. 표에 없는 커스텀 문구는 UNKNOWN으로 남는다.
- `LICENSES`(복수 라이선스 파일)와 `non-standard`는 레지스트리만으로 확정 불가하므로 보강 후에도 미확인이면 UNKNOWN으로 고지한다.
- 반환한 응답은 어떤 것도 저장하지 않는다.

## 구조

```
app/
  __init__.py        버전/서비스명
  licenses.py        SPDX 분류표·식 파서(OR/AND/WITH)·정책·점수·의무사항 (I/O 없음)
  sources.py         deps.dev / npm / PyPI 클라이언트 + TTL 캐시 + 재시도
  engine.py          입력 검증·평가·배치 감사(CI 게이트)·전이 트리 스캔·findings
  main.py            FastAPI 앱, operationId 고정 라우트, 프록시 시크릿 검증
tests/
  test_api.py        오프라인 모의(단위·경계·정책 매트릭스·장애격리) + @pytest.mark.live 스모크
  fixtures/          실제 업스트림 응답 캡처 (api.deps.dev, registry.npmjs.org, pypi.org)
scripts/
  build_docs.py      docs/openapi.json + docs/SAMPLE_OUTPUT.md 생성
  capture_fixtures.py  tests/fixtures/ 재캡처
docs/
  openapi.json       정적 OpenAPI 3.1 (MCP 툴명 operationId 고정)
  SAMPLE_OUTPUT.md   실제 라이브 응답 캡처 22섹션
API_MARKET_LISTING.md  API.market용 영문 리스팅 카피 + 요금제
RAPIDAPI_LISTING.md    RapidAPI용 영문 리스팅 카피 + 요금제
render.yaml / Dockerfile / requirements*.txt / pytest.ini
```
