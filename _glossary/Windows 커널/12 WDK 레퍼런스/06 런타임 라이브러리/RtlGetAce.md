---
title: "RtlGetAce"
ko: "ACL의 ACE 포인터 획득"
kind: function
summary: "RtlGetAce 루틴은 액세스 제어 목록(ACL)의 액세스 제어 항목(ACE)에 대한 포인터를 얻는다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetace"
---

## 공식 설명

> The RtlGetAce routine obtains a pointer to an access control entry (ACE) in an access control list (ACL).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Acl` | in | Pointer to an ACL containing the ACE to be retrieved. |  |
| `AceIndex` | in | Specifies the ACE to which a pointer is retrieved. |  |
| `Ace` | out | Pointer to a caller-allocated variable to receive the address of the ACE within the ACL. |  |

## 반환값

RtlGetAce returns STATUS_SUCCESS or an error status code such as STATUS_INVALID_PARAMETER.

## 출처

- Microsoft Learn: [RtlGetAce](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetace)
