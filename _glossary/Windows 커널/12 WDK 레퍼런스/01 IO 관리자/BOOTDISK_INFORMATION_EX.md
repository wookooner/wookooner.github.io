---
title: "BOOTDISK_INFORMATION_EX"
ko: "부팅 디스크 확장 정보"
kind: struct
summary: "BOOTDISK_INFORMATION_EX 구조체는 부팅 디스크와 시스템 디스크를 설명하는 확장 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_bootdisk_information_ex"
---

## 공식 설명

> The BOOTDISK_INFORMATION_EX structure contains extended information describing the boot and system disks.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[BOOTDISK_INFORMATION_EX.BootPartitionOffset|BootPartitionOffset]] — 부트 파티션 오프셋
- [[BOOTDISK_INFORMATION_EX.SystemPartitionOffset|SystemPartitionOffset]] — 시스템 파티션 오프셋
- [[BOOTDISK_INFORMATION_EX.BootDeviceSignature|BootDeviceSignature]] — 부트 장치 시그니처
- [[BOOTDISK_INFORMATION_EX.SystemDeviceSignature|SystemDeviceSignature]] — 시스템 장치 시그니처
- [[BOOTDISK_INFORMATION_EX.BootDeviceGuid|BootDeviceGuid]] — 부트 장치 GUID
- [[BOOTDISK_INFORMATION_EX.SystemDeviceGuid|SystemDeviceGuid]] — 시스템 장치 GUID
- [[BOOTDISK_INFORMATION_EX.BootDeviceIsGpt|BootDeviceIsGpt]] — 부트 디스크 GPT 여부
- [[BOOTDISK_INFORMATION_EX.SystemDeviceIsGpt|SystemDeviceIsGpt]] — 시스템 디스크 GPT 여부

## 출처

- Microsoft Learn: [BOOTDISK_INFORMATION_EX](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_bootdisk_information_ex)
