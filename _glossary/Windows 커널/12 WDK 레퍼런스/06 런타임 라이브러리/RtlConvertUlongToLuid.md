---
title: "RtlConvertUlongToLuid"
ko: "ulong을 LUID로 변환"
kind: function
summary: "RtlConvertUlongToLuid 루틴은 부호 없는 long 정수를 시스템이 보안 권한을 나타내는 데 사용하는 LUID(로컬 고유 식별자)로 변환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
related: ["[[RtlEqualLuid]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlconvertulongtoluid"
---

## 공식 설명

> The RtlConvertUlongToLuid routine converts an unsigned long integer to a locally unique identifier (LUID), which is used by the system to represent a security privilege.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Ulong` | in | Specifies the unsigned long integer to convert. |  |

## 반환값

RtlConvertUlongToLuid returns the converted LUID.

## 출처

- Microsoft Learn: [RtlConvertUlongToLuid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlconvertulongtoluid)
