---
title: "RtlExtendCorrelationVector"
ko: "상관 벡터 확장"
kind: function
summary: "이 루틴은 제공된 상관 벡터를 확장한다. X.i 형태의 상관 벡터의 확장 값은 X.i.0이다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode)"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlextendcorrelationvector"
---

## 공식 설명

> This routine extends the supplied correlation vector. For a correlation vector of the form X.i, the extended value is X.i.0.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CorrelationVector` | in, out | A pointer to a CORRELATION_VECTOR structure that represents the correlation vector to be extended. |  |

## 반환값

Returns an NTSTATUS value that indicates the success of failure of the operation.

## 출처

- Microsoft Learn: [RtlExtendCorrelationVector](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlextendcorrelationvector)
