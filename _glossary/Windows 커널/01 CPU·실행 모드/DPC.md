---
title: "DPC"
ko: "지연 프로시저 호출"
kind: concept
aliases: ["KDPC", "Deferred Procedure Call", "KeInsertQueueDpc"]
summary: "Deferred Procedure Call. 인터럽트 처리에서 급하지 않은 뒷일을 DISPATCH_LEVEL에서 나중에 실행하는 장치."
related: ["[[IRQL]]", "[[APC]]"]
status: draft
---

## 어떻게 쓰이나

- 하드웨어 인터럽트 루틴(ISR)은 최소 작업만 하고 `KeInsertQueueDpc`로 DPC를 큐에 넣는다. 나머지는 DPC 루틴에서.
- 타이머 만료 처리(`KeSetTimer` + DPC)에도 쓰인다.
- 구조체는 `KDPC`.

## 헷갈리는 점

- DPC 루틴은 `DISPATCH_LEVEL`에서, **아무 스레드 문맥에서나** 돈다. 특정 프로세스 메모리를 가정하면 안 된다. → [[IRQL]]
- [[APC]]와 헷갈리기 쉽다: APC는 특정 스레드 문맥, DPC는 CPU 단위.

## 확인 방법

- WinDbg: `!dpcs`
