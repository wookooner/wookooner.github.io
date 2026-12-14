---
title: "IoUnregisterBootDriverCallback"
ko: "부팅 드라이버 콜백 등록 해제"
kind: function
summary: "IoUnRegisterBootDriverCallback 루틴은 이전에 등록된 BOOT_DRIVER_CALLBACK_FUNCTION 루틴의 등록을 해제한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iounregisterbootdrivercallback"
---

## 공식 설명

> The IoUnRegisterBootDriverCallback routine unregisters a previously registered BOOT_DRIVER_CALLBACK_FUNCTION routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with  Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackHandle` | in | A handle returned from a previous call to IoRegisterBootDriverCallback. |  |

## 출처

- Microsoft Learn: [IoUnregisterBootDriverCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iounregisterbootdrivercallback)
