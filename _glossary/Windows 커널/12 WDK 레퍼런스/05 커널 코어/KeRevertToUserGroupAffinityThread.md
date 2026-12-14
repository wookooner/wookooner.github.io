---
title: "KeRevertToUserGroupAffinityThread"
ko: "스레드 그룹 선호도 복원"
kind: function
summary: "KeRevertToUserGroupAffinityThread 루틴은 호출 스레드의 그룹 선호도를 스레드가 생성된 시점의 원래 값으로 복원한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereverttousergroupaffinitythread"
---

## 공식 설명

> The KeRevertToUserGroupAffinityThread routine restores the group affinity of the calling thread to its original value at the time that the thread was created.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PreviousAffinity` | in | A pointer to the group affinity to restore. |  |

## 출처

- Microsoft Learn: [KeRevertToUserGroupAffinityThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereverttousergroupaffinitythread)
