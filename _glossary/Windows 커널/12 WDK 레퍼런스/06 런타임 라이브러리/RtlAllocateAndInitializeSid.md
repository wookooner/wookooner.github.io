---
title: "RtlAllocateAndInitializeSid"
ko: "SID 할당 및 초기화(내부용)"
kind: function
summary: "Microsoft는 RtlAllocateAndInitializeSid 함수를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlCopySid]]", "[[RtlInitializeSid]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlallocateandinitializesid"
---

## 공식 설명

> Microsoft reserves the RtlAllocateAndInitializeSid function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IdentifierAuthority` |  |  |  |
| `SubAuthorityCount` |  |  |  |
| `SubAuthority0` |  |  |  |
| `SubAuthority1` |  |  |  |
| `SubAuthority2` |  |  |  |
| `SubAuthority3` |  |  |  |
| `SubAuthority4` |  |  |  |
| `SubAuthority5` |  |  |  |
| `SubAuthority6` |  |  |  |
| `SubAuthority7` |  |  |  |
| `Sid` |  |  |  |

## 반환값

Reserved.

## 출처

- Microsoft Learn: [RtlAllocateAndInitializeSid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlallocateandinitializesid)
