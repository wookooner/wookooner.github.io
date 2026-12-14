---
title: "SecLookupWellKnownSid"
ko: "잘 알려진 SID 조회"
kind: function
summary: "SecLookupWellKnownSid는 잘 알려진 보안 식별자(SID) 유형을 입력으로 받아 이 잘 알려진 SID의 로컬 보안 식별자(SID)를 가져온다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seclookupwellknownsid"
---

## 공식 설명

> SecLookupWellKnownSid accepts a well-known security identifier (SID) type as input and retrieves the local security identifier (SID) for this well known SID.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | Ksecdd.lib |
| 최소 지원 | This SecLookupWellKnownSid function is only available starting with Windows Server 2003. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SidType` | in | An enumerated type that indicates the type of security identifier (SID) the function returns. |  |
| `Sid` | out | A pointer to a buffer that receives the SID structure that corresponds to the SidType parameter. | [[SID]] |
| `SidBufferSize` | in | A variable that specifies the size of the Sid buffer in bytes. | [[SID]] |
| `SidSize` | in_out, optional | An optional pointer to a variable that specifies the size of the Sid buffer. | [[SID]] |

## 반환값

SecLookupWellKnownSid returns STATUS_SUCCESS on success or one of the following error codes on failure: | Return code | Description | | ----------- | ----------- | | SEC_E_INTERNAL_ERROR | An internal error occurred while trying to connect to the Local System Authority (LSA) or the local procedure…

## 출처

- Microsoft Learn: [SecLookupWellKnownSid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seclookupwellknownsid)
