---
title: "IoIsValidIrpStatus"
ko: "IRP 상태 코드 유효성 검사"
kind: function
summary: "IoIsValidIrpStatus 루틴은 지정한 NTSTATUS 상태 코드 값의 유효성을 검사한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioisvalidirpstatus"
---

## 공식 설명

> The IoIsValidIrpStatus routine validates the specified NTSTATUS status code value.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Status` | in | The status code to be validated. |  |

## 반환값

IoIsValidIrpStatus returns TRUE if the Status parameter is a well-formed NTSTATUS value.

## 출처

- Microsoft Learn: [IoIsValidIrpStatus](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioisvalidirpstatus)
