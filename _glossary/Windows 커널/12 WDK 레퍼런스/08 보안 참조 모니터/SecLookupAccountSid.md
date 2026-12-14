---
title: "SecLookupAccountSid"
ko: "SID로 계정 이름 조회"
kind: function
summary: "SecLookupAccountSid는 보안 식별자(SID)를 입력으로 받아 이 SID의 계정 이름과 이 SID가 처음 발견된 도메인의 이름을 가져온다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]", "[[SecLookupAccountName]]", "[[SecLookupWellKnownSid]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seclookupaccountsid"
---

## 공식 설명

> SecLookupAccountSid accepts a security identifier (SID) as input. It retrieves the name of the account for this SID and the name of the first domain on which this SID is found.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | Ksecdd.lib |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Sid` | in | A pointer to the SID to look up. |  |
| `NameSize` | out | A pointer to a variable that specifies the size of the NameBuffer. |  |
| `NameBuffer` | in, out | A pointer to a buffer that receives the name of the account associated with the Sid. | [[SID]] |
| `DomainSize` | out | A pointer to a ULONG that specifies the size of the DomainBuffer parameter. |  |
| `DomainBuffer` | out, optional | A pointer to a buffer that receives the name of the first domain on which this SID is found. |  |
| `NameUse` | out | A pointer to a SID_NAME_USE enumerated type that receives the type of the account. |  |

## 반환값

SecLookupAccountSid returns STATUS_SUCCESS on success or one of the following error codes on failure. | Return code | Description | | ----------- | ----------- | | SEC_E_INTERNAL_ERROR | An internal error occurred while trying to connect to the Local System Authority (LSA) or the local procedure…

## 출처

- Microsoft Learn: [SecLookupAccountSid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seclookupaccountsid)
