---
title: "RtlNtStatusToDosErrorNoTeb"
ko: "NTSTATUS 변환 TEB 없음(내부용)"
kind: function
summary: "Microsoft는 RtlNtStatusToDosErrorNoTeb 함수를 내부 전용으로 예약해 두었으며, 코드에서 사용하지 말아야 한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlntstatustodoserrornoteb"
---

## 공식 설명

> Microsoft reserves the RtlNtStatusToDosErrorNoTeb function for internal use only. Don't use this function in your code.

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

RtlNtStatusToDosErrorNoTeb returns the corresponding system error code.

## 출처

- Microsoft Learn: [RtlNtStatusToDosErrorNoTeb](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlntstatustodoserrornoteb)
