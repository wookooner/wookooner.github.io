---
title: "RtlNtStatusToDosError"
ko: "NTSTATUS를 시스템 오류 코드로 변환"
kind: function
summary: "RtlNtStatusToDosError 루틴은 지정한 NTSTATUS 코드를 이에 해당하는 시스템 오류 코드로 변환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlntstatustodoserror"
---

## 공식 설명

> The RtlNtStatusToDosError routine converts the specified NTSTATUS code to its equivalent system error code.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Status` | in | The NTSTATUS code to be converted. |  |

## 반환값

RtlNtStatusToDosError returns the corresponding system error code.

## 출처

- Microsoft Learn: [RtlNtStatusToDosError](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlntstatustodoserror)
