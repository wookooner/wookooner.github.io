---
title: "IoRegisterBootDriverReinitialization"
ko: "부팅 드라이버 재초기화 등록"
kind: function
summary: "IoRegisterBootDriverReinitialization 루틴은 부팅 드라이버가 모든 장치가 열거되고 시작된 후 호출되도록 드라이버의 재초기화 루틴을 I/O 관리자에 등록하기 위해 호출한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterbootdriverreinitialization"
---

## 공식 설명

> The IoRegisterBootDriverReinitialization routine is called by a boot driver to register the driver's reinitialization routine with the I/O manager to be called after all devices have been enumerated and started.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Pointer to the driver object for the boot driver to be reinitialized. |  |
| `DriverReinitializationRoutine` | in | Pointer to the driver's Reinitialize routine. |  |
| `Context` | in, optional | Optional context pointer to be passed to the driver's reinitialization routine. |  |

## 출처

- Microsoft Learn: [IoRegisterBootDriverReinitialization](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterbootdriverreinitialization)
