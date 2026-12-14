---
title: "IoGetDmaAdapter"
ko: "DMA 어댑터 조회"
kind: function
summary: "IoGetDmaAdapter 루틴은 물리 장치 객체의 DMA 어댑터 구조체에 대한 포인터를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DRIVER_ADD_DEVICE]]", "[[DEVICE_DESCRIPTION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdmaadapter"
---

## 공식 설명

> The IoGetDmaAdapter routine returns a pointer to the DMA adapter structure for a physical device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalDeviceObject` | in, optional | Pointer to the physical device object for the device requesting the DMA adapter structure. |  |
| `DeviceDescription` | in | Pointer to a DEVICE_DESCRIPTION structure, which describes the attributes of the physical device. | [[DEVICE_DESCRIPTION]] |
| `NumberOfMapRegisters` | out | A pointer to, on output, the maximum number of map registers that the driver can allocate for any DMA transfer operation. |  |

## 반환값

IoGetDmaAdapter returns a pointer to a DMA_ADAPTER structure, which contains pointers to functions that support system-defined DMA operations.

## 출처

- Microsoft Learn: [IoGetDmaAdapter](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdmaadapter)
