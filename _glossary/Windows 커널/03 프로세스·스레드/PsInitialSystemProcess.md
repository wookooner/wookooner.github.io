---
title: "PsInitialSystemProcess"
ko: "System 프로세스 포인터"
kind: variable
decl: ntddk
summary: "System 프로세스(PID 4)의 _EPROCESS를 가리키는, ntoskrnl이 익스포트하는 전역 변수."
defined_in: "ntddk.h · extern NTKERNELAPI PEPROCESS 전역 변수"
related: ["[[System process]]", "[[EPROCESS]]", "[[Token stealing]]"]
status: draft
---

## 어떻게 쓰이나

- 타입은 `PEPROCESS`. 드라이버도 쓸 수 있다(익스포트됨).
- [[System process|System 프로세스]]의 [[TOKEN|토큰]]을 찾을 때 출발점이라 [[Token stealing]] 설명에 자주 나온다.

## 헷갈리는 점

- 변수 자체가 `_EPROCESS`가 아니라 그 **주소를 담은 포인터 변수**다. WinDbg에서 `poi()`로 한 번 따라가야 한다.

## 확인 방법

- `dt nt!_EPROCESS poi(nt!PsInitialSystemProcess) ImageFileName`
