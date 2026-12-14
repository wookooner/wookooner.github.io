---
title: "RtlLengthSid"
ko: "SID 길이 반환"
kind: function
summary: "RtlLengthSid 루틴은 유효한 보안 식별자(SID)의 길이를 바이트 단위로 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtllengthsid"
---

## 공식 설명

> The RtlLengthSid routine returns the length, in bytes, of a valid security identifier (SID).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Sid` | in | Pointer to the SID structure. |  |

## 반환값

If the SID structure is valid, RtlLengthSid returns the length, in bytes, of the SID structure.

## 출처

- Microsoft Learn: [RtlLengthSid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtllengthsid)
