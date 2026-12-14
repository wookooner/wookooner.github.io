---
title: "RtlIncrementCorrelationVector"
ko: "상관 벡터 증가"
kind: function
summary: "지정한 상관 벡터를 증가시킨다. X.i 형태의 상관 벡터의 증가된 값은 X.(i+1)이다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode)"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlincrementcorrelationvector"
---

## 공식 설명

> Increments the specified correlation vector. For a correlation vector of the form X.i, the incremented value is be X.(i+1).

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CorrelationVector` | in, out | A pointer to a CORRELATION_VECTOR structure that represents the correlation vector to be incremented. |  |

## 반환값

Returns an NTSTATUS value that indicates the success of failure of the operation.

## 출처

- Microsoft Learn: [RtlIncrementCorrelationVector](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlincrementcorrelationvector)
