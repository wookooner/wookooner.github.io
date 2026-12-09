---
title: "PsLookupProcessByProcessId"
ko: "PID로 프로세스 찾기"
kind: function
aliases: ["PsLookupThreadByThreadId", "PspCidTable"]
summary: "PID로 프로세스의 _EPROCESS 포인터를 얻는 함수. 참조 카운트가 하나 올라가므로 다 쓰면 내려야 한다."
defined_in: "ntoskrnl.exe · 익스포트 (ntifs.h)"
related: ["[[EPROCESS]]", "[[ObDereferenceObject]]", "[[Reference count]]"]
status: draft
---

## 어떻게 쓰이나

- `NTSTATUS PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process);`
- 성공하면 객체 [[Reference count|참조]]가 +1 된다. 사용 후 [[ObDereferenceObject]]를 꼭 부른다.
- 내부적으로 PID → 객체 표(`PspCidTable`)를 찾는다.

## 헷갈리는 점

- `ObDereferenceObject`를 빠뜨리면 프로세스 객체가 영원히 해제되지 않는다(누수). 반대로 두 번 부르면 [[Use-after-free]] 위험.
- PID는 재사용된다. 오래 들고 있던 PID로 찾으면 다른 프로세스일 수 있다.
- 스레드용 짝: `PsLookupThreadByThreadId`.
