---
title: "DEVICE_DESCRIPTION"
ko: "DMA 장치 설명 구조체"
kind: struct
aliases: ["DEVICE_DESCRIPTION_VERSION", "DEVICE_DESCRIPTION_VERSION1", "DEVICE_DESCRIPTION_VERSION2", "DEVICE_DESCRIPTION_VERSION3"]
summary: "DEVICE_DESCRIPTION 구조체는 드라이버가 DMA 어댑터를 요청하는 대상 물리 장치의 특성을 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_description"
---

## 공식 설명

> The DEVICE_DESCRIPTION structure describes the attributes of the physical device for which a driver is requesting a DMA adapter.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Supported starting with Windows 2000. |

## 필드

- [[DEVICE_DESCRIPTION.Version|Version]] — 구조체 버전
- [[DEVICE_DESCRIPTION.Master|Master]] — 버스 마스터 DMA 장치 여부
- [[DEVICE_DESCRIPTION.ScatterGather|ScatterGather]] — 스캐터/개더 지원
- [[DEVICE_DESCRIPTION.DemandMode|DemandMode]] — 디맨드 모드
- [[DEVICE_DESCRIPTION.AutoInitialize|AutoInitialize]] — 자동 초기화 모드
- [[DEVICE_DESCRIPTION.Dma32BitAddresses|Dma32BitAddresses]] — 32비트 DMA 주소
- [[DEVICE_DESCRIPTION.IgnoreCount|IgnoreCount]] — 전송 카운터 무시
- [[DEVICE_DESCRIPTION.Reserved1|Reserved1]] — 시스템 예약
- [[DEVICE_DESCRIPTION.Dma64BitAddresses|Dma64BitAddresses]] — 64비트 DMA 주소
- [[DEVICE_DESCRIPTION.BusNumber|BusNumber]] — 버스 번호
- [[DEVICE_DESCRIPTION.DmaChannel|DmaChannel]] — DMA 채널 번호
- [[DEVICE_DESCRIPTION.InterfaceType|InterfaceType]] — 인터페이스 유형
- [[DEVICE_DESCRIPTION.DmaWidth|DmaWidth]] — DMA 데이터 폭
- [[DEVICE_DESCRIPTION.DmaSpeed|DmaSpeed]] — DMA 속도
- [[DEVICE_DESCRIPTION.MaximumLength|MaximumLength]] — 최대 전송 길이
- [[DEVICE_DESCRIPTION.DmaPort|DmaPort]] — 마이크로채널 포트 번호
- [[DEVICE_DESCRIPTION.DmaAddressWidth|DmaAddressWidth]] — DMA 주소 폭
- [[DEVICE_DESCRIPTION.DmaControllerInstance|DmaControllerInstance]]
- [[DEVICE_DESCRIPTION.DmaRequestLine|DmaRequestLine]] — DMA 요청 라인
- [[DEVICE_DESCRIPTION.DeviceAddress|DeviceAddress]] — 장치 주소

## 출처

- Microsoft Learn: [DEVICE_DESCRIPTION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_description)
