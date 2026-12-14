---
title: "IoGetAffinityInterrupt"
ko: "인터럽트 선호도 조회"
kind: function
summary: "자세한 내용은 WdmlibIoGetAffinityInterrupt 함수를 참조한다. #define IoGetAffinityInterrupt WdmlibIoGetAffinityInterrupt"
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetaffinityinterrupt"
---

## 공식 설명

> For more information, see the WdmlibIoGetAffinityInterrupt function.#define IoGetAffinityInterrupt WdmlibIoGetAffinityInterrupt

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InterruptObject` | in | For more information, see the WdmlibIoGetAffinityInterrupt function. |  |
| `GroupAffinity` | out | For more information, see the WdmlibIoGetAffinityInterrupt function. |  |

## 반환값

For more information, see the WdmlibIoGetAffinityInterrupt function.

## 출처

- Microsoft Learn: [IoGetAffinityInterrupt](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetaffinityinterrupt)
