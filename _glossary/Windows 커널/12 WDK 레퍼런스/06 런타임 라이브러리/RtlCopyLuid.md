---
title: "RtlCopyLuid"
ko: "LUID 복사"
kind: function
summary: "RtlCopyLuid 루틴은 로컬 고유 식별자(LUID)를 버퍼에 복사한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlEqualLuid]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcopyluid"
---

## 공식 설명

> The RtlCopyLuid routine copies a locally unique identifier (LUID) to a buffer.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DestinationLuid` | out | Pointer to a caller-allocated buffer to receive a copy of the source LUID structure. |  |
| `SourceLuid` | in | Pointer to the source LUID structure to be copied. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlCopyLuid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcopyluid)
