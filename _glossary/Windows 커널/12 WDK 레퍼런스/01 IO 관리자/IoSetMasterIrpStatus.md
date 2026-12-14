---
title: "IoSetMasterIrpStatus"
ko: "마스터 IRP 상태 조건부 설정"
kind: function
summary: "IoSetMasterIrpStatus 루틴은 IRP의 Status 값을 지정한 NTSTATUS 값으로 조건부로 바꾼다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetmasterirpstatus"
---

## 공식 설명

> The IoSetMasterIrpStatus routine conditionally replaces the Status value in an IRP with the specified NTSTATUS value.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MasterIrp` | in, out | A pointer to the master IRP. |  |
| `Status` | in | An NTSTATUS value to compare to the Status member of the I/O status block in the master IRP. |  |

## 출처

- Microsoft Learn: [IoSetMasterIrpStatus](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetmasterirpstatus)
