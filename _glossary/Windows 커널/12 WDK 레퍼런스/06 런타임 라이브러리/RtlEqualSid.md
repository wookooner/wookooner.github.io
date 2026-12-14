---
title: "RtlEqualSid"
ko: "SID 동일 여부 비교"
kind: function
summary: "RtlEqualSid 루틴은 두 보안 식별자(SID) 값이 같은지 판별한다. 두 SID는 정확히 일치해야 같은 것으로 간주된다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlequalsid"
---

## 공식 설명

> The RtlEqualSid routine determines whether two security identifier (SID) values are equal. Two SIDs must match exactly to be considered equal.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Sid1` | in | Pointer to the first SID structure to compare. |  |
| `Sid2` | in | Pointer to the second SID structure to compare. |  |

## 반환값

RtlEqualSid returns TRUE if the SID structures are equal, FALSE otherwise.

## 출처

- Microsoft Learn: [RtlEqualSid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlequalsid)
