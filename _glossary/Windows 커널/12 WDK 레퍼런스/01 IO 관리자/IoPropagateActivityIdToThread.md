---
title: "IoPropagateActivityIdToThread"
ko: "IRP 활동 ID를 스레드에 전파"
kind: function
summary: "IoPropagateActivityIdToThread 루틴은 IRP의 활동 ID를 현재 스레드와 연결한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iopropagateactivityidtothread"
---

## 공식 설명

> The IoPropagateActivityIdToThread routine associates the activity ID from an IRP with the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with  Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | The IRP whose ID will be propagated to the thread. |  |
| `PropagatedId` | out | A pointer to memory allocated by the caller to store the ID in the thread. |  |
| `OriginalId` |  |  |  |

## 반환값

IoPropagateActivityIdToThread returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [IoPropagateActivityIdToThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iopropagateactivityidtothread)
