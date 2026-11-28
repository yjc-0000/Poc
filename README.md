# cJSON 알려진 CVE 재현 (보안프로그래밍 과제 03)

생성형 AI(Claude)와 AddressSanitizer(ASan)를 사용해 C JSON 파서 **cJSON**의 알려진 CVE 3건을 로컬에서 재현하고, 패치 버전과 대조하는 자료입니다. 보안프로그래밍 중간 대체과제 03(AI 기반 CVE 분석)용 공유 레포입니다.

> ⚠️ **교육용입니다.** 여기 PoC는 **이미 공개·패치된** CVE를 재현할 뿐입니다. 새 취약점 제보 대상이 아니며, 깃헙 PR/이슈로 보낼 것도 없습니다. 반드시 **본인 소유 PC 또는 VM(허가된 실습 환경)** 에서만 돌리세요.

## 무엇을 재현하나

| CVE | 유형 | 함수 | 취약 버전 | 수정 |
|---|---|---|---|---|
| CVE-2024-31755 | NULL 역참조 | `cJSON_SetValuestring` | ≤ 1.7.17 | 1.7.18 |
| CVE-2023-53154 | 힙 버퍼 over-read | `parse_string` | < 1.7.18 | 1.7.18 |
| CVE-2026-87933 | Use-After-Free | `cJSONUtils_MergePatch` | 1.7.0~1.7.19 | 커밋 6d9f244 (#1065) |

각 CVE를 **취약 버전에서 재현(ASan 크래시)** 하고 **최신 HEAD에서 정상 동작**함을 대조합니다. 이 before/after는 "분석 환경이 실제 버그를 잡는다"는 **방법 검증**이며, 핵심 발견은 아래입니다.

## 주요 발견 — JSON Pointer 배열 인덱스 정수 오버플로 (코드 분석 발굴)

AI 코드 분석으로 `cJSON_Utils.c`의 `decode_array_index_from_pointer`에서 **정수 오버플로 가드 부재**를 발견했습니다. JSON Pointer의 배열 인덱스가 `size_t`로 누적되는데 오버플로 검사가 없어, 범위 밖의 거대 인덱스가 2^64로 래핑돼 **유효 원소에 aliasing**됩니다.

```
/0                     -> A
/18446744073709551616  -> A    # 2^64가 /0과 동일 (최신 HEAD에서 재현)
/18446744073709551618  -> C
/3                     -> (none, 범위밖 정상 거부)
```

- 유형: 정수 오버플로/aliasing (CWE-190), **논리 취약점** — ASan+UBSan 깨끗(unsigned 래핑은 정의된 동작, 메모리 안전성 아님)
- 상태: **최신 HEAD(`6d9f244`)에 잔존**
- 신규성: 같은 함수의 CVE-2025-57052(오타 → OOB 읽기, 1.7.19 수정)와 **별개 결함**. 할당된 CVE 어디에도 이 숫자-only 오버플로 변종 없음(2026-11 기준). 2026년 7월 대량 공개(33건)에서 CVE 할당된 건 JSON Patch 재귀·Compare 복잡도·비원자 패치 3건뿐으로, 본 건과 무관.

실행:
```bash
# <cJSON> = cJSON 소스 경로 (run.sh가 받아둔 .work/cJSON 사용 가능)
gcc -g -fsanitize=address,undefined -I<cJSON> \
    poc/poc_decode_array_index_overflow.c <cJSON>/cJSON.c <cJSON>/cJSON_Utils.c -lm -o poc_idx && ./poc_idx
```

## 준비물

| OS | 설치 |
|---|---|
| Linux / WSL(우분투) | `sudo apt install -y build-essential git` |
| macOS | `xcode-select --install` (clang + git) |

## 빠른 시작

```bash
git clone <이 레포 주소>
cd cjson-cve-repro
./run.sh
```

스크립트가 cJSON을 받아 취약 버전(worktree)을 만들고, 6번(3 CVE × 취약/패치) 컴파일·실행합니다. 취약 버전은 ASan 리포트를 뱉고, 패치 버전은 정상 출력합니다.

## 예상 결과 (이걸 스크린샷)

| CVE | 취약 버전 | 패치(HEAD) |
|---|---|---|
| CVE-2024-31755 | `AddressSanitizer: SEGV ... cJSON.c:413` | `returned: (nil)` |
| CVE-2023-53154 | `heap-buffer-overflow ... parse_string` | `parsed: (nil)` |
| CVE-2026-87933 | `heap-use-after-free ... cJSON_Duplicate_rec` | `merged: [1,2,3]` |

> 취약 버전이 크래시로 멈추는 게 **정상**입니다 — 그게 버그가 존재한다는 증거입니다.

## 디렉토리 구조

```
cjson-cve-repro/
├── README.md          이 파일
├── run.sh             전체 재현 스크립트
└── poc/
    ├── poc_cve_2024_31755.c   NULL 역참조
    ├── poc_cve_2023_53154.c   힙 over-read
    ├── poc_cve_2026_87933.c   use-after-free
    ├── poc_decode_array_index_overflow.c   ★ 주요 발견: 정수 오버플로 aliasing
    └── fuzzer.c               최신 버전 신규 탐색용 변이 퍼저(ASan)
```

## 수동 재현 (스크립트 없이)

```bash
# 소스 준비
git clone https://github.com/DaveGamble/cJSON.git
git -C cJSON worktree add ../cjson-1.7.17 v1.7.17      # 취약 버전
git -C cJSON worktree add ../cjson-prefix 6d9f244~1    # UAF 수정 직전

# 예: CVE-2024-31755
gcc -g -fsanitize=address -Ipoc -Icjson-1.7.17 poc/poc_cve_2024_31755.c cjson-1.7.17/cJSON.c -lm -o p && ./p   # 취약 → SEGV
gcc -g -fsanitize=address -Ipoc -IcJSON       poc/poc_cve_2024_31755.c cJSON/cJSON.c       -lm -o p && ./p   # 패치 → (nil)
```

CVE-2026-87933은 `cJSON_Utils.c`도 함께 컴파일해야 합니다(`cjson-prefix/cJSON_Utils.c`).

## 신규 탐색(퍼저)

`poc/fuzzer.c`는 최신 HEAD를 대상으로 파싱·출력·복제·JSON Patch 경로를 변이 입력으로 두드리는 ASan 퍼저입니다. 참고로 1,000만 회 이상 돌려도 신규 크래시는 없었습니다(OSS-Fuzz로 관리되는 성숙한 코드베이스). "신규 없음"도 과제의 정당한 결과입니다.

```bash
gcc -O1 -g -fsanitize=address,undefined -IcJSON poc/fuzzer.c cJSON/cJSON.c cJSON/cJSON_Utils.c -lm -o fuzzer
ASAN_OPTIONS=detect_leaks=0 ./fuzzer 3000000 deadbeef
```

## 각자 할 일

- 보고서·PoC는 공유하되 **재현은 각자 본인 PC에서** 돌려 ASan 출력을 캡처하세요.
- 그래야 발표/질의 때 직접 설명할 수 있고, "기술적 검증"(최대 배점) 근거가 확실해집니다.

## 참고

- cJSON: https://github.com/DaveGamble/cJSON
- CVE 레코드: NVD/MITRE에서 각 CVE 번호로 조회
- AddressSanitizer: https://github.com/google/sanitizers/wiki/AddressSanitizer
