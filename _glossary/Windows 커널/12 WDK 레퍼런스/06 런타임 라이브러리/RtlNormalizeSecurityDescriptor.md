---
title: "RtlNormalizeSecurityDescriptor"
ko: "보안 설명자 정규화"
kind: function
summary: "보안 설명자의 레이아웃을 수정할 수 있는 방법을 찾기 위해 검사한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlnormalizesecuritydescriptor"
---

## 공식 설명

> Examines a security descriptor for ways to modify its layout.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | APC_LEVEL |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurityDescriptor` |  |  |  |
| `SecurityDescriptorLength` |  |  |  |
| `NewSecurityDescriptor` |  | If present and points to non-NULL, a modified security descriptor is instead constructed directly in the buffer (assumed to be at least of length SecurityDescriptorLength) provided by the caller. |  |
| `NewSecurityDescriptorLength` |  |  |  |
| `CheckOnly` |  |  |  |

## 반환값

Returns TRUE if modifications were made or would have been made and FALSE otherwise (including failure).

## 출처

- Microsoft Learn: [RtlNormalizeSecurityDescriptor](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlnormalizesecuritydescriptor)
