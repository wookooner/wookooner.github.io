---
title: "RtlValidateCorrelationVector"
ko: "상관 벡터 유효성 검사"
kind: function
summary: "지정한 상관 벡터가 Correlation Vector Specification(v2)을 준수하는지 검사한다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode)"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlvalidatecorrelationvector"
---

## 공식 설명

> Validates the specified correlation vector to check whether it conforms to the Correlation Vector Specification (v2).

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Vector` |  |  |  |

## 반환값

Returns an NTSTATUS value that indicates the success of failure of the operation.

## 출처

- Microsoft Learn: [RtlValidateCorrelationVector](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlvalidatecorrelationvector)
