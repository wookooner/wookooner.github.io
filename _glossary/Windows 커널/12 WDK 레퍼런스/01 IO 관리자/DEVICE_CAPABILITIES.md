---
title: "DEVICE_CAPABILITIES"
ko: "장치 기능 구조체"
kind: struct
summary: "DEVICE_CAPABILITIES 구조체는 장치의 PnP 및 전원 기능을 설명하며, IRP_MN_QUERY_CAPABILITIES IRP에 대한 응답으로 반환된다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_capabilities"
---

## 공식 설명

> A DEVICE_CAPABILITIES structure describes PnP and power capabilities of a device. This structure is returned in response to an IRP_MN_QUERY_CAPABILITIES IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[DEVICE_CAPABILITIES.Size|Size]] — 구조체 크기
- [[DEVICE_CAPABILITIES.Version|Version]] — 구조체 버전
- [[DEVICE_CAPABILITIES.DeviceD1|DeviceD1]] — D1 전원 상태 지원
- [[DEVICE_CAPABILITIES.DeviceD2|DeviceD2]] — D2 전원 상태 지원
- [[DEVICE_CAPABILITIES.LockSupported|LockSupported]] — 잠금 지원
- [[DEVICE_CAPABILITIES.EjectSupported|EjectSupported]] — 꺼내기 지원
- [[DEVICE_CAPABILITIES.Removable|Removable]] — 제거 가능 여부
- [[DEVICE_CAPABILITIES.DockDevice|DockDevice]] — 도킹 주변기기 여부
- [[DEVICE_CAPABILITIES.UniqueID|UniqueID]] — 고유 ID 여부
- [[DEVICE_CAPABILITIES.SilentInstall|SilentInstall]] — 자동 설치
- [[DEVICE_CAPABILITIES.RawDeviceOK|RawDeviceOK]] — 원시 장치 허용
- [[DEVICE_CAPABILITIES.SurpriseRemovalOK|SurpriseRemovalOK]] — 예기치 않은 제거 허용
- [[DEVICE_CAPABILITIES.WakeFromD0|WakeFromD0]] — D0에서 깨우기
- [[DEVICE_CAPABILITIES.WakeFromD1|WakeFromD1]] — D1에서 깨우기
- [[DEVICE_CAPABILITIES.WakeFromD2|WakeFromD2]] — D2에서 깨우기
- [[DEVICE_CAPABILITIES.WakeFromD3|WakeFromD3]] — D3에서 깨우기
- [[DEVICE_CAPABILITIES.HardwareDisabled|HardwareDisabled]] — 하드웨어 비활성화
- [[DEVICE_CAPABILITIES.NonDynamic|NonDynamic]] — 향후 사용 예약
- [[DEVICE_CAPABILITIES.WarmEjectSupported|WarmEjectSupported]] — 향후 사용 예약
- [[DEVICE_CAPABILITIES.NoDisplayInUI|NoDisplayInUI]] — UI에 표시 안 함
- [[DEVICE_CAPABILITIES.Reserved1|Reserved1]] — 시스템 예약
- [[DEVICE_CAPABILITIES.WakeFromInterrupt|WakeFromInterrupt]] — 깨우기 이벤트 처리 주체
- [[DEVICE_CAPABILITIES.SecureDevice|SecureDevice]] — 보안 장치 여부
- [[DEVICE_CAPABILITIES.ChildOfVgaEnabledBridge|ChildOfVgaEnabledBridge]] — VGA 활성 브리지의 자식
- [[DEVICE_CAPABILITIES.DecodeIoOnBoot|DecodeIoOnBoot]] — 부팅 시 I/O 디코드
- [[DEVICE_CAPABILITIES.Reserved|Reserved]] — 시스템 예약
- [[DEVICE_CAPABILITIES.Address|Address]] — 버스상 주소
- [[DEVICE_CAPABILITIES.UINumber|UINumber]] — UI 번호
- [[DEVICE_CAPABILITIES.DeviceState|DeviceState]] — 시스템 상태별 장치 전원 상태
- [[DEVICE_CAPABILITIES.SystemWake|SystemWake]] — 최저 깨우기 시스템 전원 상태
- [[DEVICE_CAPABILITIES.DeviceWake|DeviceWake]] — 최저 깨우기 장치 전원 상태
- [[DEVICE_CAPABILITIES.D1Latency|D1Latency]] — D1 복귀 지연 시간
- [[DEVICE_CAPABILITIES.D2Latency|D2Latency]] — D2 복귀 지연 시간
- [[DEVICE_CAPABILITIES.D3Latency|D3Latency]] — D3 복귀 지연 시간

## 출처

- Microsoft Learn: [DEVICE_CAPABILITIES](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_capabilities)
