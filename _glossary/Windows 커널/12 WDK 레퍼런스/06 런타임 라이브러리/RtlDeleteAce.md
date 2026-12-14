---
title: "RtlDeleteAce"
ko: "ACE 삭제"
kind: function
summary: "RtlDeleteAce 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[ACL]]", "[[RtlAddAce]]", "[[RtlCreateAcl]]", "[[RtlGetAce]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldeleteace"
---

## 공식 설명

> Learn more about the RtlDeleteAce function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Server 2003 SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Acl` | in, out | Pointer to the ACL to be modified. |  |
| `AceIndex` | in | Specifies the ACE to delete. |  |

## 반환값

RtlDeleteAce returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following: | Return code | Description | | ----------- | ----------- | | STATUS_INVALID_PARAMETER | One of the parameter values was invalid. | Possible reasons for STATUS_INVALID_PARAMETER include: * The…

## 출처

- Microsoft Learn: [RtlDeleteAce](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldeleteace)
