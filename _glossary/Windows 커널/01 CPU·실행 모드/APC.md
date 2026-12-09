---
title: "APC"
ko: "비동기 프로시저 호출"
kind: concept
aliases: ["KAPC", "Asynchronous Procedure Call", "QueueUserAPC"]
summary: "Asynchronous Procedure Call. 특정 스레드의 문맥에서 나중에 실행되도록 예약하는 함수 호출."
related: ["[[IRQL]]", "[[DPC]]", "[[KTHREAD]]"]
status: draft
---

## 어떻게 쓰이나

- 커널 APC와 사용자 APC가 있다. 구조체는 `KAPC`.
- 사용자 APC는 스레드가 alertable 대기(`SleepEx`, `WaitForSingleObjectEx` 등) 상태일 때 실행된다. 사용자 모드에선 `QueueUserAPC`.
- I/O 완료 처리 같은 커널 내부 작업이 해당 스레드 문맥에서 일어나야 할 때 쓰인다.

## 헷갈리는 점

- `APC_LEVEL`(1)은 APC 전달을 막는 IRQL이다. → [[IRQL]]
- [[DPC]]는 CPU 단위·임의 문맥, APC는 스레드 단위·그 스레드 문맥.
- APC 주입은 코드 인젝션 기법으로도 자주 언급된다.

## 확인 방법

- WinDbg: `!apc`
