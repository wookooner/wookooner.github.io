---
title: "IoStartNextPacket"
ko: "다음 장치 큐 요청 시작"
kind: "function"
aliases: []
summary: "기본 장치 큐에서 다음 IRP 처리를 진행하도록 I/O 관리자에 알린다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

기본 장치 큐에서 다음 IRP 처리를 진행하도록 I/O 관리자에 알린다.

## 헷갈리는 점

KMDF 순차 큐의 디스패치와 다른 모델이다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `IoStartNextPacket` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iostartnextpacket).

## 공식 레퍼런스 (Microsoft Learn)

> The IoStartNextPacket routine in wdm.h dequeues the next IRP from the given device object's associated device queue and calls the driver's StartIo routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object for which the IRP is to be dequeued. |  |
| `Cancelable` | in | Specifies whether IRPs in the device queue can be canceled. |  |

### 출처

- Microsoft Learn: [IoStartNextPacket](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iostartnextpacket)
