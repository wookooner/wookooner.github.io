---
title: "IoGetPagingIoPriority"
ko: "페이징 I/O 우선순위 조회"
kind: function
summary: "IoGetPagingIoPriority 루틴은 페이징 I/O 요청의 우선순위 수준을 나타낸다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetpagingiopriority"
---

## 공식 설명

> The IoGetPagingIoPriority routine indicates the priority level of a paging I/O request.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Microsoft Windows Server 2003 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | Pointer to the IRP to be tested for paging priority. |  |

## 반환값

IoGetPagingIoPriority returns the IO_PAGING_PRIORITY value for the associated IRP.

## 출처

- Microsoft Learn: [IoGetPagingIoPriority](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetpagingiopriority)
