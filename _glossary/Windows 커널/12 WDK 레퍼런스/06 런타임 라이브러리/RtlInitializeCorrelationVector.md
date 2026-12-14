---
title: "RtlInitializeCorrelationVector"
ko: "상관 벡터 초기화"
kind: function
summary: "제공된 GUID로 지정한 상관 벡터를 초기화한다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode)"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializecorrelationvector"
---

## 공식 설명

> Initializes the specified correlation vector with the supplied GUID.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CorrelationVector` | in, out | A pointer to a CORRELATION_VECTOR structure that represents the correlation vector to be initialized. |  |
| `Version` | in | The version of the correlation vector. |  |
| `Guid` | in | The GUID to initialize the correlation vector. |  |

## 반환값

Returns an NTSTATUS value that indicates the success of failure of the operation.

## 출처

- Microsoft Learn: [RtlInitializeCorrelationVector](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializecorrelationvector)
