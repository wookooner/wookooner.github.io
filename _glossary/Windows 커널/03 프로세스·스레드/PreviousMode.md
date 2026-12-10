---
title: "PreviousMode"
ko: "이전 모드"
kind: field
aliases: ["KPROCESSOR_MODE", "KernelMode", "UserMode", "ExGetPreviousMode", "KeGetPreviousMode", "RequestorMode", "KTHREAD.PreviousMode", "Irp->RequestorMode"]
summary: "현재 커널 작업을 시작시킨 쪽이 사용자 모드인지 커널 모드인지 나타내는 스레드 값. 인자 검증 여부를 결정한다."
defined_in: "_KTHREAD의 필드"
related: ["[[KTHREAD]]", "[[Nt vs Zw]]", "[[ProbeForRead]]", "[[Access mode mismatch]]", "[[ObReferenceObjectByHandle]]", "[[AccessMode]]"]
status: draft
---

## 어떻게 쓰이나

- [[KTHREAD|_KTHREAD]]의 필드. 타입은 `KPROCESSOR_MODE`: `KernelMode`(0) / `UserMode`(1).
- [[System call|시스템 콜]]로 들어오면 UserMode가 된다. 커널이 `Zw*`를 부르면 KernelMode로 바뀐다. → [[Nt vs Zw]]
- 드라이버는 문서화된 `ExGetPreviousMode()`로 값을 읽을 수 있다. 시스템 서비스와 커널 API는 이 값이 UserMode일 때 API 계약에 따라 [[ProbeForRead]] 같은 포인터 검사나 접근 검사를 수행한다.
- [[ObReferenceObjectByHandle]]의 `AccessMode` 인자에도 이 값을 넘긴다.

## 헷갈리는 점

- "이 스레드가 지금 어떤 모드인가"가 아니라 "**이 요청이 어디서 왔나**"다.
- 드라이버가 사용자 요청을 처리하면서 KernelMode를 넘기면 검사가 빠진다. → [[Access mode mismatch]]
- IRP에서는 요청을 만든 쪽의 모드를 `Irp->RequestorMode`에 별도로 보존한다.

## 확인 방법

- `dt nt!_KTHREAD @$thread PreviousMode` — 현재 스레드의 값을 확인한다.
- `dt nt!_KTHREAD PreviousMode` — 필드 위치와 타입만 확인한다.
