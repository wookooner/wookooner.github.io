---
title: "RtlAddAce"
ko: "ACE 추가"
kind: function
summary: "RtlAddAce 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[ACL]]", "[[RtlAddAccessAllowedAce]]", "[[RtlCreateAcl]]", "[[RtlDeleteAce]]", "[[RtlGetAce]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdace"
---

## 공식 설명

> Learn more about the RtlAddAce function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Windows Server 2003 with SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Acl` | in, out | Pointer to the ACL to be modified. |  |
| `AceRevision` | in | ACL revision level of the ACE to be added. | [[ACL]] |
| `StartingAceIndex` | in | Specifies the position in the ACL's list of ACEs at which to add new ACEs. |  |
| `AceList` | in | Pointer to a buffer containing a list of one or more ACEs to be added to the specified ACL. |  |
| `AceListLength` | in | Size, in bytes, of the input buffer pointed to by the AceList parameter. |  |

## 반환값

RtlAddAce returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following: | Return code | Description | | ----------- | ----------- | | STATUS_BUFFER_TOO_SMALL | The new ACEs do not fit into the ACL.

## 출처

- Microsoft Learn: [RtlAddAce](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtladdace)
