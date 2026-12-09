---
title: "_ETHREAD"
ko: "실행부 스레드 블록"
kind: struct
aliases: ["ETHREAD", "PETHREAD", "PsGetCurrentThread"]
summary: "스레드 하나를 나타내는 커널 객체(실행부 부분). 맨 앞 필드 Tcb가 _KTHREAD다."
defined_in: "ntoskrnl.exe · 비공개 구조체 (PETHREAD만 노출)"
related: ["[[KTHREAD]]", "[[EPROCESS]]", "[[TEB]]", "[[Impersonation]]"]
status: draft
---

## 어떻게 쓰이나

- 스레드가 생성되면 [[Process Manager]]가 할당한다. "스레드 객체" = `_ETHREAD`.
- 자주 나오는 필드: `Cid`(프로세스 ID + 스레드 ID), 가장 중인 토큰 정보([[Impersonation]]), I/O 요청 목록 등.
- 드라이버에서는 `PETHREAD` 포인터로 다룬다. `PsGetCurrentThread()`, `PsLookupThreadByThreadId()`.

## 헷갈리는 점

- `_ETHREAD` ⊃ `_KTHREAD`, `_EPROCESS` ⊃ `_KPROCESS`와 같은 구조. → [[Executive]]
- 필드 오프셋은 빌드마다 다르다.

## 확인 방법

- `dt nt!_ETHREAD`, `!thread`
