---
title: "RtlLengthRequiredSid"
ko: "필요한 SID 버퍼 길이 반환"
kind: function
summary: "RtlLengthRequiredSid 루틴은 지정한 수의 하위 권한을 가진 보안 식별자(SID)를 저장하는 데 필요한 버퍼의 길이를 바이트 단위로 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtllengthrequiredsid"
---

## 공식 설명

> The RtlLengthRequiredSid routine returns the length, in bytes, of the buffer required to store a security identifier (SID) with a specified number of subauthorities.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SubAuthorityCount` | in | The number of subauthorities to be stored in the SID. |  |

## 반환값

RtlLengthRequiredSid returns the length, in bytes, of the buffer required to store the SID structure.

## 출처

- Microsoft Learn: [RtlLengthRequiredSid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtllengthrequiredsid)
