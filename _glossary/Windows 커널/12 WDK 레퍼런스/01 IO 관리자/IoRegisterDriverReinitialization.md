---
title: "IoRegisterDriverReinitialization"
ko: "드라이버 재초기화 루틴 등록"
kind: function
summary: "IoRegisterDriverReinitialization 루틴은 드라이버가 초기화 또는 재초기화 중에 호출하여, 드라이버(및 경우에 따라 시스템)의 초기화가 완료되기 전에 Reinitialize 루틴이 다시 호출되도록 등록한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterdriverreinitialization"
---

## 공식 설명

> The IoRegisterDriverReinitialization routine is called by a driver during its initialization or reinitialization to register its Reinitialize routine to be called again before the driver's and, possibly the system's, initialization is complete.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Pointer to the driver object that was input to the DriverEntry routine. |  |
| `DriverReinitializationRoutine` | in | Pointer to the driver's Reinitialize routine. |  |
| `Context` | in, optional | Pointer to the context to be passed to the driver's Reinitialize routine. |  |

## 출처

- Microsoft Learn: [IoRegisterDriverReinitialization](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterdriverreinitialization)
