---
title: "IO_RESOURCE_DESCRIPTOR"
ko: "I/O 리소스 설명자"
kind: struct
aliases: ["CM_RESOURCE_CONNECTION_CLASS_GPIO", "CM_RESOURCE_CONNECTION_CLASS_SERIAL", "CM_RESOURCE_CONNECTION_TYPE_GPIO_IO", "CM_RESOURCE_CONNECTION_TYPE_SERIAL_I2C", "CM_RESOURCE_CONNECTION_TYPE_SERIAL_SPI", "CM_RESOURCE_CONNECTION_TYPE_SERIAL_UART", "CM_RESOURCE_INTERRUPT_LATCHED", "CM_RESOURCE_INTERRUPT_LEVEL_SENSITIVE", "CM_RESOURCE_INTERRUPT_MESSAGE", "CM_RESOURCE_INTERRUPT_POLICY_INCLUDED", "CM_RESOURCE_INTERRUPT_SECONDARY_INTERRUPT", "CM_RESOURCE_INTERRUPT_WAKE_HINT", "IO_RESOURCE_ALTERNATIVE", "IO_RESOURCE_DEFAULT", "IO_RESOURCE_PREFERRED"]
summary: "_IO_RESOURCE_DESCRIPTOR 구조체(wdm.h)는 장치가 사용할 수 있는 한 가지 유형의 원시 하드웨어 리소스 범위를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IO_RESOURCE_LIST]]", "[[IO_RESOURCE_REQUIREMENTS_LIST]]", "[[IoConnectInterrupt]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_resource_descriptor"
---

## 공식 설명

> The _IO_RESOURCE_DESCRIPTOR structure (wdm.h) describes a range of raw hardware resources, of one type, that can be used by a device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_RESOURCE_DESCRIPTOR.Option|Option]] — 리소스 옵션
- [[IO_RESOURCE_DESCRIPTOR.Type|Type]] — 리소스 유형
- [[IO_RESOURCE_DESCRIPTOR.ShareDisposition|ShareDisposition]] — 공유 방식
- [[IO_RESOURCE_DESCRIPTOR.Spare1|Spare1]] — 예비 필드 1
- [[IO_RESOURCE_DESCRIPTOR.Flags|Flags]] — 플래그
- [[IO_RESOURCE_DESCRIPTOR.Spare2|Spare2]] — 예비 필드 2
- [[IO_RESOURCE_DESCRIPTOR.u|u]] — u 공용체
- [[IO_RESOURCE_DESCRIPTOR.u.Port|u.Port]] — I/O 포트 범위
- [[IO_RESOURCE_DESCRIPTOR.u.Port.Length|u.Port.Length]] — 포트 범위 길이
- [[IO_RESOURCE_DESCRIPTOR.u.Port.Alignment|u.Port.Alignment]] — 포트 정렬
- [[IO_RESOURCE_DESCRIPTOR.u.Port.MinimumAddress|u.Port.MinimumAddress]] — 최소 포트 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Port.MaximumAddress|u.Port.MaximumAddress]] — 최대 포트 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Memory|u.Memory]] — 메모리 주소 범위
- [[IO_RESOURCE_DESCRIPTOR.u.Memory.Length|u.Memory.Length]] — 메모리 범위 길이
- [[IO_RESOURCE_DESCRIPTOR.u.Memory.Alignment|u.Memory.Alignment]] — 메모리 정렬
- [[IO_RESOURCE_DESCRIPTOR.u.Memory.MinimumAddress|u.Memory.MinimumAddress]] — 최소 메모리 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Memory.MaximumAddress|u.Memory.MaximumAddress]] — 최대 메모리 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Interrupt|u.Interrupt]] — 인터럽트 벡터 범위
- [[IO_RESOURCE_DESCRIPTOR.u.Interrupt.MinimumVector|u.Interrupt.MinimumVector]] — 최소 벡터
- [[IO_RESOURCE_DESCRIPTOR.u.Interrupt.MaximumVector|u.Interrupt.MaximumVector]] — 최대 벡터
- [[IO_RESOURCE_DESCRIPTOR.u.Interrupt.Group|u.Interrupt.Group]] — 프로세서 그룹 번호
- [[IO_RESOURCE_DESCRIPTOR.u.Interrupt.AffinityPolicy|u.Interrupt.AffinityPolicy]] — 선호도 정책
- [[IO_RESOURCE_DESCRIPTOR.u.Interrupt.PriorityPolicy|u.Interrupt.PriorityPolicy]] — 우선순위 정책
- [[IO_RESOURCE_DESCRIPTOR.u.Interrupt.TargetedProcessors|u.Interrupt.TargetedProcessors]] — 대상 프로세서
- [[IO_RESOURCE_DESCRIPTOR.u.Dma|u.Dma]] — DMA 설정
- [[IO_RESOURCE_DESCRIPTOR.u.Dma.MinimumChannel|u.Dma.MinimumChannel]] — 최소 DMA 채널
- [[IO_RESOURCE_DESCRIPTOR.u.Dma.MaximumChannel|u.Dma.MaximumChannel]] — 최대 DMA 채널
- [[IO_RESOURCE_DESCRIPTOR.u.DmaV3|u.DmaV3]] — DMA V3 설정
- [[IO_RESOURCE_DESCRIPTOR.u.DmaV3.RequestLine|u.DmaV3.RequestLine]] — 요청 라인 번호
- [[IO_RESOURCE_DESCRIPTOR.u.DmaV3.Reserved|u.DmaV3.Reserved]] — 예약됨
- [[IO_RESOURCE_DESCRIPTOR.u.DmaV3.Channel|u.DmaV3.Channel]] — DMA 채널 번호
- [[IO_RESOURCE_DESCRIPTOR.u.DmaV3.TransferWidth|u.DmaV3.TransferWidth]] — 전송 폭
- [[IO_RESOURCE_DESCRIPTOR.u.Generic|u.Generic]] — 일반 리소스
- [[IO_RESOURCE_DESCRIPTOR.u.Generic.Length|u.Generic.Length]] — 길이
- [[IO_RESOURCE_DESCRIPTOR.u.Generic.Alignment|u.Generic.Alignment]] — 정렬
- [[IO_RESOURCE_DESCRIPTOR.u.Generic.MinimumAddress|u.Generic.MinimumAddress]] — 최소 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Generic.MaximumAddress|u.Generic.MaximumAddress]] — 최대 주소
- [[IO_RESOURCE_DESCRIPTOR.u.DevicePrivate|u.DevicePrivate]] — 장치 전용 데이터
- [[IO_RESOURCE_DESCRIPTOR.u.DevicePrivate.Data|u.DevicePrivate.Data]] — 데이터
- [[IO_RESOURCE_DESCRIPTOR.u.BusNumber|u.BusNumber]] — 버스 번호 범위
- [[IO_RESOURCE_DESCRIPTOR.u.BusNumber.Length|u.BusNumber.Length]] — 필요한 버스 번호 수
- [[IO_RESOURCE_DESCRIPTOR.u.BusNumber.MinBusNumber|u.BusNumber.MinBusNumber]] — 최소 버스 번호
- [[IO_RESOURCE_DESCRIPTOR.u.BusNumber.MaxBusNumber|u.BusNumber.MaxBusNumber]] — 최대 버스 번호
- [[IO_RESOURCE_DESCRIPTOR.u.BusNumber.Reserved|u.BusNumber.Reserved]] — 예약됨
- [[IO_RESOURCE_DESCRIPTOR.u.ConfigData|u.ConfigData]] — 구성 데이터
- [[IO_RESOURCE_DESCRIPTOR.u.ConfigData.Priority|u.ConfigData.Priority]] — 우선순위
- [[IO_RESOURCE_DESCRIPTOR.u.ConfigData.Reserved1|u.ConfigData.Reserved1]] — 예약됨 1
- [[IO_RESOURCE_DESCRIPTOR.u.ConfigData.Reserved2|u.ConfigData.Reserved2]] — 예약됨 2
- [[IO_RESOURCE_DESCRIPTOR.u.Memory40|u.Memory40]] — 40비트 메모리 범위
- [[IO_RESOURCE_DESCRIPTOR.u.Memory40.Length40|u.Memory40.Length40]] — 40비트 길이
- [[IO_RESOURCE_DESCRIPTOR.u.Memory40.Alignment40|u.Memory40.Alignment40]] — 40비트 정렬
- [[IO_RESOURCE_DESCRIPTOR.u.Memory40.MinimumAddress|u.Memory40.MinimumAddress]] — 최소 메모리 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Memory40.MaximumAddress|u.Memory40.MaximumAddress]] — 최대 메모리 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Memory48|u.Memory48]] — 48비트 메모리 범위
- [[IO_RESOURCE_DESCRIPTOR.u.Memory48.Length48|u.Memory48.Length48]] — 48비트 길이
- [[IO_RESOURCE_DESCRIPTOR.u.Memory48.Alignment48|u.Memory48.Alignment48]] — 48비트 정렬
- [[IO_RESOURCE_DESCRIPTOR.u.Memory48.MinimumAddress|u.Memory48.MinimumAddress]] — 최소 메모리 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Memory48.MaximumAddress|u.Memory48.MaximumAddress]] — 최대 메모리 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Memory64|u.Memory64]] — 64비트 메모리 범위
- [[IO_RESOURCE_DESCRIPTOR.u.Memory64.Length64|u.Memory64.Length64]] — 64비트 길이
- [[IO_RESOURCE_DESCRIPTOR.u.Memory64.Alignment64|u.Memory64.Alignment64]] — 64비트 정렬
- [[IO_RESOURCE_DESCRIPTOR.u.Memory64.MinimumAddress|u.Memory64.MinimumAddress]] — 최소 메모리 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Memory64.MaximumAddress|u.Memory64.MaximumAddress]] — 최대 메모리 주소
- [[IO_RESOURCE_DESCRIPTOR.u.Connection|u.Connection]] — 연결 리소스
- [[IO_RESOURCE_DESCRIPTOR.u.Connection.Class|u.Connection.Class]] — 연결 클래스
- [[IO_RESOURCE_DESCRIPTOR.u.Connection.Type|u.Connection.Type]] — 연결 유형
- [[IO_RESOURCE_DESCRIPTOR.u.Connection.Reserved1|u.Connection.Reserved1]] — 예약됨 1
- [[IO_RESOURCE_DESCRIPTOR.u.Connection.Reserved2|u.Connection.Reserved2]] — 예약됨 2
- [[IO_RESOURCE_DESCRIPTOR.u.Connection.IdLowPart|u.Connection.IdLowPart]] — 연결 ID 하위 부분
- [[IO_RESOURCE_DESCRIPTOR.u.Connection.IdHighPart|u.Connection.IdHighPart]] — 연결 ID 상위 부분

## 출처

- Microsoft Learn: [IO_RESOURCE_DESCRIPTOR](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_resource_descriptor)
