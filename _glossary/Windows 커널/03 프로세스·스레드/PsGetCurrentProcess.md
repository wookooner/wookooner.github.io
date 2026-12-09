---
title: "PsGetCurrentProcess"
ko: "현재 프로세스 얻기"
kind: function
aliases: ["IoGetCurrentProcess", "PsGetCurrentProcessId"]
summary: "지금 실행 중인 스레드가 붙어 있는 프로세스의 PEPROCESS를 돌려준다. 참조 카운트는 올리지 않는다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[EPROCESS]]", "[[PsLookupProcessByProcessId]]", "[[KeStackAttachProcess]]"]
status: draft
---

## 어떻게 쓰이나

- `PEPROCESS PsGetCurrentProcess(void);` (`IoGetCurrentProcess`도 같은 값)
- 디스패치 루틴이 요청한 프로세스 문맥에서 돌 때(예: [[IRP_MJ_DEVICE_CONTROL]]의 최상위 드라이버) 요청자 프로세스를 알 수 있다.
- PID만 필요하면 `PsGetCurrentProcessId()`.

## 헷갈리는 점

- **참조를 올리지 않는다** → [[ObDereferenceObject]]를 부르면 안 된다.
- [[KeStackAttachProcess|attach]] 중에는 attach된 프로세스를 돌려준다.
- [[DPC]]나 작업 스레드에서는 임의의 프로세스(대개 System)다.
