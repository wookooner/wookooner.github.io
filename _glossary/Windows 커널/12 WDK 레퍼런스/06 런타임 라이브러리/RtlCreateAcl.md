---
title: "RtlCreateAcl"
ko: "ACL 생성 및 초기화"
kind: function
summary: "RtlCreateAcl 루틴은 액세스 제어 목록(ACL)을 생성하고 초기화한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreateacl"
---

## 공식 설명

> The RtlCreateAcl routine creates and initializes an access control list (ACL).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Acl` | out | Pointer to a caller-allocated buffer to receive the initialized ACL structure. |  |
| `AclLength` | in | Length, in bytes, of the buffer pointed to by the Acl parameter. |  |
| `AclRevision` |  | Value Meaning ACL_REVISION The revision level valid on all Windows versions. |  |

## 반환값

RtlCreateAcl can return one of the following status values: Return code Description STATUS_SUCCESS The ACL was successfully created and initialized.

## 출처

- Microsoft Learn: [RtlCreateAcl](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreateacl)
