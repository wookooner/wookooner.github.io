---
title: "RtlEqualPrefixSid"
ko: "SID 접두사 동일 여부 비교"
kind: function
summary: "RtlEqualPrefixSid 루틴은 두 보안 식별자(SID) 접두사가 같은지 판별한다. SID 접두사는 마지막 하위 권한 값을 제외한 전체 SID이다."
defined_in: "ntifs.h · Ntdll.dll"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlequalprefixsid"
---

## 공식 설명

> The RtlEqualPrefixSid routine determines whether two security-identifier (SID) prefixes are equal. An SID prefix is the entire SID except for the last subauthority value.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | Ntdll.lib · Ntdll.dll |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Sid1` | in | Pointer to the first SID structure to compare. |  |
| `Sid2` | in | Pointer to the second SID structure to compare. |  |

## 반환값

RtlEqualPrefixSid returns TRUE if the SID prefixes are equal, FALSE otherwise.

## 출처

- Microsoft Learn: [RtlEqualPrefixSid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlequalprefixsid)
