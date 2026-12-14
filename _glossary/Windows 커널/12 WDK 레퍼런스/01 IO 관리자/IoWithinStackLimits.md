---
title: "IoWithinStackLimits"
ko: "스택 경계 내 여부 확인"
kind: function
summary: "IoWithinStackLimits 루틴은 메모리 영역이 현재 스레드의 스택 한계 내에 있는지 판단한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoGetInitialStack]]", "[[IoGetRemainingStackSize]]", "[[IoGetStackLimits]]", "[[KeExpandKernelStackAndCallout]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowithinstacklimits"
---

## 공식 설명

> The IoWithinStackLimits routine determines whether a region of memory is within the stack limit of the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RegionStart` | in | A pointer to the start of the region. |  |
| `RegionSize` | in | The size of the region. |  |

## 반환값

IoWithinStackLimits returns TRUE is the current thread's stack contains the region completely and FALSE otherwise.

## 출처

- Microsoft Learn: [IoWithinStackLimits](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowithinstacklimits)
