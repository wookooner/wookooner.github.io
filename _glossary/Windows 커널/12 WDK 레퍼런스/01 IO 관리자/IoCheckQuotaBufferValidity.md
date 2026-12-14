---
title: "IoCheckQuotaBufferValidity"
ko: "할당량 버퍼 유효성 검사"
kind: function
summary: "IoCheckQuotaBufferValidity 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckquotabuffervalidity"
---

## 공식 설명

> Learn more about the IoCheckQuotaBufferValidity function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `QuotaBuffer` | in | Pointer to the buffer containing the quota entries to be checked. |  |
| `QuotaLength` | in | Length, in bytes, of QuotaBuffer. |  |
| `ErrorOffset` | out | A variable to receive the offset of the offending entry in the quota buffer if an error is found. |  |

## 반환값

IoCheckQuotaBufferValidity returns STATUS_SUCCESS if the quota buffer is valid.

## 출처

- Microsoft Learn: [IoCheckQuotaBufferValidity](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckquotabuffervalidity)
