---
title: "IoGetIoPriorityHint"
ko: "I/O 우선순위 힌트 조회"
kind: function
summary: "IoGetIoPriorityHint 루틴은 IRP에서 우선순위 힌트 값을 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiopriorityhint"
---

## 공식 설명

> The IoGetIoPriorityHint routine gets the priority hint value from an IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | Specifies the IRP to obtain the priority hint from. |  |

## 반환값

IoGetIoPriorityHint returns the IO_PRIORITY_HINT value that indicates the current priority hint.

## 출처

- Microsoft Learn: [IoGetIoPriorityHint](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiopriorityhint)
