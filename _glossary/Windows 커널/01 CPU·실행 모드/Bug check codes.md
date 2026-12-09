---
title: "버그체크 코드"
ko: "Bug check codes"
kind: constant
aliases: ["Bug check codes", "IRQL_NOT_LESS_OR_EQUAL", "DRIVER_IRQL_NOT_LESS_OR_EQUAL", "PAGE_FAULT_IN_NONPAGED_AREA", "KMODE_EXCEPTION_NOT_HANDLED", "SYSTEM_SERVICE_EXCEPTION", "KERNEL_SECURITY_CHECK_FAILURE", "BAD_POOL_HEADER", "BAD_POOL_CALLER", "DRIVER_VERIFIER_DETECTED_VIOLATION", "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", "MANUALLY_INITIATED_CRASH"]
summary: "BSOD 원인을 나타내는 번호. 커널 버그 분석에서 자주 보는 것들만 모았다."
related: ["[[Bug check]]", "[[IRQL]]", "[[Driver Verifier]]"]
status: draft
---

## 자주 보는 코드

| 코드 | 이름 | 흔한 원인 |
|---|---|---|
| 0x0A | `IRQL_NOT_LESS_OR_EQUAL` | 높은 [[IRQL]]에서 페이지 아웃 가능 메모리·잘못된 주소 접근 |
| 0xD1 | `DRIVER_IRQL_NOT_LESS_OR_EQUAL` | 위와 같은데 드라이버에서 발생 |
| 0x50 | `PAGE_FAULT_IN_NONPAGED_AREA` | 존재하지 않는 커널 주소 접근 (해제된 메모리, 잘못된 포인터) |
| 0x1E | `KMODE_EXCEPTION_NOT_HANDLED` | 커널 모드 예외를 아무도 처리 안 함 |
| 0x3B | `SYSTEM_SERVICE_EXCEPTION` | 시스템 콜 처리 중 예외 |
| 0x139 | `KERNEL_SECURITY_CHECK_FAILURE` | 커널이 손상 감지 (예: [[LIST_ENTRY]] 연결 깨짐, 스택 쿠키) |
| 0x19 | `BAD_POOL_HEADER` | [[POOL_HEADER]] 손상 → [[Pool overflow]] 의심 |
| 0xC2 | `BAD_POOL_CALLER` | 잘못된 풀 해제 (이중 해제 등) |
| 0xC4 | `DRIVER_VERIFIER_DETECTED_VIOLATION` | [[Driver Verifier]]가 규칙 위반 감지 |
| 0xFC | `ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY` | 실행 불가 메모리 실행 시도 ([[NX]]) |
| 0xE2 | `MANUALLY_INITIATED_CRASH` | 사용자가 일부러 덤프를 만든 경우 |

## 헷갈리는 점

- 같은 코드라도 인자 1~4의 의미가 코드마다 다르다. Microsoft의 Bug Check Code Reference에서 코드별 인자 설명을 본다.
- [[PatchGuard]] 감지는 0x109 `CRITICAL_STRUCTURE_CORRUPTION`.

## 확인 방법

- WinDbg: `!analyze -v` (코드·인자·스택 요약)
