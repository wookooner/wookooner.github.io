---
title: "ExRaiseDatatypeMisalignment"
ko: "데이터 정렬 오류 예외 발생"
kind: function
summary: "ExRaiseDatatypeMisalignment 루틴은 구조적 예외 처리와 함께 사용하여, 드라이버가 I/O 요청을 처리하는 중 발생한 데이터 형식 정렬 오류에 대해 드라이버가 정한 예외를 던질 수 있다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exraisedatatypemisalignment"
---

## 공식 설명

> The ExRaiseDatatypeMisalignment routine can be used with structured exception handling to throw a driver-determined exception for a misaligned data type that occurs when a driver processes I/O requests.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 출처

- Microsoft Learn: [ExRaiseDatatypeMisalignment](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exraisedatatypemisalignment)
