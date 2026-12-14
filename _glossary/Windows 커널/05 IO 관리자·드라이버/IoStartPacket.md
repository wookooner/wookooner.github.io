---
title: "IoStartPacket"
ko: "패킷 기반 I/O 시작 요청"
kind: "function"
aliases: []
summary: "기존 WDM 패킷 큐 모델에서 IRP를 장치 큐에 넣거나 StartIo 처리를 시작한다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

기존 WDM 패킷 큐 모델에서 IRP를 장치 큐에 넣거나 StartIo 처리를 시작한다.

## 헷갈리는 점

네트워크 패킷 송신을 뜻하는 함수가 아니다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `IoStartPacket` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iostartpacket).

## 공식 레퍼런스 (Microsoft Learn)

> The IoStartPacket routine in wdm.h calls the driver's StartIo routine with an IRP or inserts the IRP into the device queue for the given device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the target device object for the IRP. |  |
| `Irp` | in | Pointer to the IRP to be processed. |  |
| `Key` | in, optional | Pointer to a value that determines where to insert the packet into the device queue. |  |
| `CancelFunction` | in, optional | Specifies the entry point for a driver-supplied Cancel routine. |  |

### 출처

- Microsoft Learn: [IoStartPacket](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iostartpacket)
