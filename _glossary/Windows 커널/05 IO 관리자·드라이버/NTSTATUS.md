---
title: "NTSTATUS"
ko: "NT 상태 코드"
kind: type
aliases: ["NT_SUCCESS", "STATUS_SUCCESS", "STATUS_ACCESS_DENIED", "STATUS_INVALID_PARAMETER", "STATUS_PENDING", "STATUS_OBJECT_NAME_NOT_FOUND"]
summary: "커널 함수의 반환 코드 타입(32비트). 최상위 비트로 성공/실패를 구분한다."
defined_in: "WDK 헤더 (ntstatus.h)"
related: ["[[IO_STATUS_BLOCK]]", "[[IoCompleteRequest]]"]
status: draft
---

## 어떻게 쓰이나

- 성공 확인은 `NT_SUCCESS(status)` 매크로로(0 이상이면 성공·정보).
- 자주 보는 값: `STATUS_SUCCESS`(0), `STATUS_PENDING`(0x103), `STATUS_ACCESS_DENIED`(0xC0000022), `STATUS_INVALID_PARAMETER`(0xC000000D), `STATUS_BUFFER_TOO_SMALL`(0xC0000023), `STATUS_INVALID_DEVICE_REQUEST`(0xC0000010), `STATUS_ACCESS_VIOLATION`(0xC0000005).

## 헷갈리는 점

- Win32 오류 코드(`GetLastError`, 예: 5 = ERROR_ACCESS_DENIED)와 다른 체계다. ntdll이 변환한다(`RtlNtStatusToDosError`).
- `0xC...`는 오류, `0x8...`는 경고, `0x4...`는 정보.

## 확인 방법

- WinDbg: `!error <값>`
