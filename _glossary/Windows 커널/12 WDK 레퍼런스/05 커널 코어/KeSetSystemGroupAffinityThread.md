---
title: "KeSetSystemGroupAffinityThread"
ko: "스레드 그룹 번호/선호도 변경"
kind: function
summary: "KeSetSystemGroupAffinityThread 루틴은 호출 스레드의 그룹 번호와 선호도 마스크를 변경한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetsystemgroupaffinitythread"
---

## 공식 설명

> The KeSetSystemGroupAffinityThread routine changes the group number and affinity mask of the calling thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 7. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Affinity` | in | A pointer to a GROUP_AFFINITY structure that specifies the new group number and group-relative affinity mask for the calling thread. |  |
| `PreviousAffinity` | out, optional | A pointer to a caller-allocated GROUP_AFFINITY structure into which the routine writes information about the previous group affinity of the calling thread. |  |

## 출처

- Microsoft Learn: [KeSetSystemGroupAffinityThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetsystemgroupaffinitythread)
