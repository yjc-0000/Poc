#!/usr/bin/env bash
# cJSON 알려진 CVE 재현 스크립트 (ASan)
# 취약 버전에서는 ASan 크래시, 패치(HEAD)에서는 정상 동작을 보여준다.
# 사용법: ./run.sh   (스크립트가 있는 폴더에서 실행)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
POC="$HERE/poc"
WORK="$HERE/.work"
mkdir -p "$WORK"; cd "$WORK"

echo "==> cJSON 소스 준비"
[ -d cJSON ] || git clone --quiet https://github.com/DaveGamble/cJSON.git cJSON
[ -d cjson-1.7.17 ] || git -C cJSON worktree add --quiet ../cjson-1.7.17 v1.7.17
[ -d cjson-prefix ] || git -C cJSON worktree add --quiet ../cjson-prefix 6d9f244~1

ASAN="-g -fsanitize=address -fno-omit-frame-pointer"

run() { # 설명 인클루드폴더 소스... PoC
  echo; echo "########################################"
  echo "# $1"
  echo "########################################"
  shift
  gcc $ASAN "$@" -lm -o /tmp/poc_bin 2>/tmp/cc.err || { echo "[컴파일 실패]"; cat /tmp/cc.err; return; }
  /tmp/poc_bin; echo "[종료코드 $?]"
}

echo; echo "===================== CVE-2024-31755 (NULL 역참조) ====================="
run "취약 1.7.17 -> SEGV 예상"  -I "$POC" -I cjson-1.7.17 "$POC/poc_cve_2024_31755.c" cjson-1.7.17/cJSON.c
run "패치 HEAD   -> returned: (nil) 예상" -I "$POC" -I cJSON "$POC/poc_cve_2024_31755.c" cJSON/cJSON.c

echo; echo "===================== CVE-2023-53154 (힙 over-read) ====================="
run "취약 1.7.17 -> heap-buffer-overflow 예상" -I "$POC" -I cjson-1.7.17 "$POC/poc_cve_2023_53154.c" cjson-1.7.17/cJSON.c
run "패치 HEAD   -> parsed: (nil) 예상" -I "$POC" -I cJSON "$POC/poc_cve_2023_53154.c" cJSON/cJSON.c

echo; echo "===================== CVE-2026-87933 (use-after-free) ====================="
run "취약(수정직전) -> heap-use-after-free 예상" -I "$POC" -I cjson-prefix "$POC/poc_cve_2026_87933.c" cjson-prefix/cJSON.c cjson-prefix/cJSON_Utils.c
run "패치 HEAD      -> merged: [1,2,3] 예상" -I "$POC" -I cJSON "$POC/poc_cve_2026_87933.c" cJSON/cJSON.c cJSON/cJSON_Utils.c

echo; echo "==> 완료. 취약 버전의 ASan 빨간 리포트와 패치 버전의 정상 출력을 캡처하세요."
