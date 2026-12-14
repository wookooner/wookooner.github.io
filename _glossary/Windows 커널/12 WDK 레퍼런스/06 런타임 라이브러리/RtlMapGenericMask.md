---
title: "RtlMapGenericMask"
ko: "일반 액세스 권한 매핑"
kind: function
summary: "RtlMapGenericMask 루틴은 ACCESS_MASK로 지정된 비일반(nongeneric) 액세스 권한을 판별한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlmapgenericmask"
---

## 공식 설명

> The RtlMapGenericMask routine determines the nongeneric access rights specified by an ACCESS_MASK.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AccessMask` | in, out | Pointer to an ACCESS_MASK variable. |  |
| `GenericMapping` | in | Pointer to a GENERIC_MAPPING structure that describes the specific access rights that correspond to each generic access right. |  |

## 반환값

None

## 출처

- Microsoft Learn: [RtlMapGenericMask](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlmapgenericmask)
