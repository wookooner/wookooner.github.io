---
title: "IoRegisterBootDriverCallback"
ko: "부팅 드라이버 콜백 등록"
kind: function
summary: "IoRegisterBootDriverCallback 루틴은 부팅 시작 드라이버와 해당 종속 DLL의 초기화 중에 호출될 BOOT_DRIVER_CALLBACK_FUNCTION 루틴을 등록한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterbootdrivercallback"
---

## 공식 설명

> The IoRegisterBootDriverCallback routine registers a BOOT_DRIVER_CALLBACK_FUNCTION routine to be called during the initialization of a boot-start driver and its dependent DLLs.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with  Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackFunction` | in | A pointer to the BOOT_DRIVER_CALLBACK_FUNCTION routine to be called when initializing a boot-start driver or DLL. |  |
| `CallbackContext` | in, optional | A driver-defined context to be passed to the BOOT_DRIVER_CALLBACK_FUNCTION routine pointed to by CallbackFunction. |  |

## 반환값

A handle that represents the registration.

## 출처

- Microsoft Learn: [IoRegisterBootDriverCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterbootdrivercallback)
