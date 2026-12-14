---
title: "IoCheckEaBufferValidity"
ko: "EA 버퍼 유효성 검사"
kind: function
summary: "IoCheckEaBufferValidity 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[확장 속성 (EA)]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckeabuffervalidity"
---

## 공식 설명

> Learn more about the IoCheckEaBufferValidity function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `EaBuffer` | in | Pointer to the buffer containing the EAs to be checked. |  |
| `EaLength` | in | Length, in bytes, of EaBuffer. | [[확장 속성 (EA)]] |
| `ErrorOffset` | out | Pointer to a variable that receives the offset of the offending entry in the EA buffer if an error is found. |  |

## 반환값

IoCheckEaBufferValidity returns STATUS_SUCCESS if the EA buffer is valid; otherwise it returns STATUS_EA_LIST_INCONSISTENT.

## 출처

- Microsoft Learn: [IoCheckEaBufferValidity](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckeabuffervalidity)
