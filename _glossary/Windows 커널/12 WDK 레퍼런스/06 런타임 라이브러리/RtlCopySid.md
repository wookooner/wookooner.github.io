---
title: "RtlCopySid"
ko: "SID 복사"
kind: function
summary: "RtlCopySid 루틴은 보안 식별자(SID) 값을 버퍼에 복사한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcopysid"
---

## 공식 설명

> The RtlCopySid routine copies the value of a security identifier (SID) to a buffer.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationSidLength` | in | Length, in bytes, of the buffer to receive the copy of the SID. |  |
| `DestinationSid` | in | Pointer to a caller-allocated buffer to receive a copy of the source SID structure. |  |
| `SourceSid` | in | Pointer to the source SID structure to be copied. |  |

## 반환값

RtlCopySid returns STATUS_SUCCESS if the SID was successfully copied.

## 출처

- Microsoft Learn: [RtlCopySid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcopysid)
