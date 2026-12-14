---
title: "RtlSubAuthoritySid"
ko: "SID 하위 권한 포인터 반환"
kind: function
summary: "RtlSubAuthoritySid 루틴은 보안 식별자(SID)의 지정한 하위 권한에 대한 포인터를 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsubauthoritysid"
---

## 공식 설명

> The RtlSubAuthoritySid routine returns a pointer to a specified subauthority of a security identifier (SID).

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Sid` | in | Pointer to the SID structure. |  |
| `SubAuthority` |  |  |  |

## 반환값

If the call to RtlSubAuthoritySid succeeds, the return value is a pointer to the specified SID subauthority.

## 출처

- Microsoft Learn: [RtlSubAuthoritySid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsubauthoritysid)
