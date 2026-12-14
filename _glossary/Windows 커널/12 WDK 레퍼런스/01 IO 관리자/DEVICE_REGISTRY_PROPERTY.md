---
title: "DEVICE_REGISTRY_PROPERTY"
ko: "장치 레지스트리 속성"
kind: type
summary: "DEVICE_REGISTRY_PROPERTY 열거형은 레지스트리에 저장된 장치 속성을 식별한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoGetDeviceProperty]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-device_registry_property"
---

## 공식 설명

> The DEVICE_REGISTRY_PROPERTY enumeration identifies device properties that are stored in the registry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 값

- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyDeviceDescription|DevicePropertyDeviceDescription]] — 장치 설명
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyHardwareID|DevicePropertyHardwareID]] — 하드웨어 ID
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyCompatibleIDs|DevicePropertyCompatibleIDs]] — 호환 ID
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyBootConfiguration|DevicePropertyBootConfiguration]] — 부팅 구성(원시)
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyBootConfigurationTranslated|DevicePropertyBootConfigurationTranslated]] — 부팅 구성(변환)
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyClassName|DevicePropertyClassName]] — 설정 클래스 이름
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyClassGuid|DevicePropertyClassGuid]] — 설정 클래스 GUID
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyDriverKeyName|DevicePropertyDriverKeyName]] — 드라이버 키 이름
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyManufacturer|DevicePropertyManufacturer]] — 제조업체
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyFriendlyName|DevicePropertyFriendlyName]] — 친숙한 이름
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyLocationInformation|DevicePropertyLocationInformation]] — 위치 정보
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyPhysicalDeviceObjectName|DevicePropertyPhysicalDeviceObjectName]] — PDO 이름
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyBusTypeGuid|DevicePropertyBusTypeGuid]] — 버스 유형 GUID
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyLegacyBusType|DevicePropertyLegacyBusType]] — 레거시 버스 유형
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyBusNumber|DevicePropertyBusNumber]] — 레거시 버스 번호
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyEnumeratorName|DevicePropertyEnumeratorName]] — 열거자 이름
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyAddress|DevicePropertyAddress]] — 장치 주소
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyUINumber|DevicePropertyUINumber]] — UI 번호
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyInstallState|DevicePropertyInstallState]] — 설치 상태
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyRemovalPolicy|DevicePropertyRemovalPolicy]] — 제거 정책
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyResourceRequirements|DevicePropertyResourceRequirements]] — 리소스 요구 사항
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyAllocatedResources|DevicePropertyAllocatedResources]] — 할당된 리소스
- [[DEVICE_REGISTRY_PROPERTY.DevicePropertyContainerID|DevicePropertyContainerID]] — 컨테이너 ID

## 출처

- Microsoft Learn: [DEVICE_REGISTRY_PROPERTY](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ne-wdm-device_registry_property)
