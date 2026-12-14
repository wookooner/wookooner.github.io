---
title: "KeRevertToUserAffinityThreadEx"
ko: "스레드 이전 선호도 복원"
kind: function
summary: "KeRevertToUserAffinityThreadEx 루틴은 현재 스레드의 이전 선호도를 복원한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereverttouseraffinitythreadex"
---

## 공식 설명

> The KeRevertToUserAffinityThreadEx routine restores the previous affinity of the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Affinity` | in | A KAFFINITY-typed variable that specifies the new system affinity of the current thread. |  |

## 출처

- Microsoft Learn: [KeRevertToUserAffinityThreadEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereverttouseraffinitythreadex)
