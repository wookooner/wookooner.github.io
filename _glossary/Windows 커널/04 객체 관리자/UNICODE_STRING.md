---
title: "UNICODE_STRING"
ko: "유니코드 문자열 구조체"
kind: struct
aliases: ["_UNICODE_STRING", "PUNICODE_STRING", "ANSI_STRING"]
summary: "커널의 기본 문자열 타입. 길이(바이트)와 버퍼 포인터를 가지며 NUL 종료를 보장하지 않는다."
defined_in: "WDK 헤더 (ntdef.h) · 공개 구조체"
related: ["[[OBJECT_ATTRIBUTES]]", "[[Double fetch]]", "[[Integer overflow]]", "[[RtlInitUnicodeString]]"]
status: draft
---

## 어떻게 쓰이나

- `typedef struct _UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } UNICODE_STRING;`
- `Length`는 문자열 길이, `MaximumLength`는 [[UNICODE_STRING.Buffer|버퍼]]의 용량이다. 둘 다 바이트 단위이며 문자열 끝의 NUL은 `Length`에서 제외한다.
- 초기화: `RtlInitUnicodeString(&s, L"\\Device\\X")`, 상수는 `RTL_CONSTANT_STRING(L"...")`.
- 비교·복사: `RtlCompareUnicodeString`, `RtlCopyUnicodeString`.

## 헷갈리는 점

- **`Buffer`가 NUL로 끝난다고 가정하고 `wcslen`·`wcscpy`를 쓰면 안 된다.** 범위를 넘어 읽는 버그의 흔한 원인.
- 사용자에게서 받은 `UNICODE_STRING`은 구조체도, `Buffer`도 사용자 메모리다. 둘 다 검사·복사해야 한다. → [[Double fetch]]
- `USHORT`라 최대 길이 65535바이트. 길이 계산 시 [[Integer overflow]] 주의.

## 확인 방법

- `dS <주소>` (UNICODE_STRING 출력), `dt nt!_UNICODE_STRING`
