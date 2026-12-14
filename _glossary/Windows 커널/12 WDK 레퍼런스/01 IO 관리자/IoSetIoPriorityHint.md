---
title: "IoSetIoPriorityHint"
ko: "I/O 우선순위 힌트 설정"
kind: function
summary: "IoSetIoPriorityHint 루틴은 IRP의 우선순위 힌트 값을 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetiopriorityhint"
---

## 공식 설명

> The IoSetIoPriorityHint routine sets the priority hint value for an IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | Specifies the IRP to set the priority hint value for. |  |
| `PriorityHint` | in | Specifies the IO_PRIORITY_HINT value that indicates the new priority hint. |  |

## 반환값

IoSetIoPriorityHint returns STATUS_SUCCESS if the operation succeeds and the appropriate NTSTATUS value if the operation fails.

## 출처

- Microsoft Learn: [IoSetIoPriorityHint](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetiopriorityhint)
