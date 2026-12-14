---
title: "DRIVER_REINITIALIZE"
ko: "드라이버 재초기화 루틴"
kind: function
summary: "Reinitialize 루틴은 드라이버의 DriverEntry 루틴이 반환된 후 드라이버와 장치 초기화를 계속한다."
defined_in: "각 드라이버가 구현 (프로토타입: ntddk.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[IoRegisterDriverReinitialization]]", "[[IoRegisterBootDriverReinitialization]]", "[[DriverEntry]]", "[[DRIVER_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-driver_reinitialize"
---

## 공식 설명

> The Reinitialize routine continues driver and device initialization after the driver's DriverEntry routine returns.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Called at PASSIVE_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Caller-supplied pointer to a DRIVER_OBJECT structure. | [[DRIVER_OBJECT]] |
| `Context` | in, optional | Caller-supplied pointer to context information, specified in a previous call to IoRegisterDriverReinitialization or IoRegisterBootDriverReinitialization. | [[IoRegisterDriverReinitialization]], [[IoRegisterBootDriverReinitialization]] |
| `Count` | in | Caller-supplied value representing the number of times the *Reinitialize* routine has been called, including the current call. |  |

## 출처

- Microsoft Learn: [DRIVER_REINITIALIZE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-driver_reinitialize)
