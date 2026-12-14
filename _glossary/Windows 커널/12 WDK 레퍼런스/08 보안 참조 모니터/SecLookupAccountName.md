---
title: "SecLookupAccountName"
ko: "계정 이름으로 SID 조회"
kind: function
summary: "SecLookupAccountName은 계정을 입력으로 받아 해당 계정의 보안 식별자(SID)와 계정이 발견된 도메인 이름을 가져온다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[SID]]", "[[SecLookupAccountSid]]", "[[SecLookupWellKnownSid]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seclookupaccountname"
---

## 공식 설명

> SecLookupAccountName accepts an account as input and retrieves a security identifier (SID) for the account and the name of the domain on which the account was found.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | Ksecdd.lib |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Name` | in | A pointer to a Unicode string that specifies the account name. |  |
| `SidSize` | in, out | A pointer to a variable that specifies the size of the Sid buffer. | [[SID]] |
| `Sid` | out | A pointer to a buffer that receives the SID structure that corresponds to the account name pointed to by the Name parameter. |  |
| `NameUse` | out | A pointer to a SID_NAME_USE enumerated type that receives the type of the account. |  |
| `DomainSize` | out | A pointer to A ULONG that receives the size of the ReferencedDomain parameter. |  |
| `ReferencedDomain` | in_out, optional | Pointer to a buffer for the name of the domain where the account name is found. |  |

## 반환값

SecLookupAccountName returns STATUS_SUCCESS on success or one of the following error codes on failure. | Return code | Description | | ----------- | ----------- | | SEC_E_INTERNAL_ERROR | An internal error occurred while trying to connect to the Local System Authority (LSA) or the local procedure…

## 출처

- Microsoft Learn: [SecLookupAccountName](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seclookupaccountname)
