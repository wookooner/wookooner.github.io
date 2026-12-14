---
title: "BOOTDISK_INFORMATION"
ko: "부팅 디스크 정보"
kind: struct
summary: "BOOTDISK_INFORMATION 구조체는 부팅 디스크와 시스템 디스크를 설명하는 기본 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_bootdisk_information"
---

## 공식 설명

> The BOOTDISK_INFORMATION structure contains basic information describing the boot and system disks.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Drivers on Microsoft Windows XP and later versions of the Windows operating system should use the BOOTDISK_INFORMATION_EX structure instead. |

## 필드

- [[BOOTDISK_INFORMATION.BootPartitionOffset|BootPartitionOffset]] — 부트 파티션 오프셋
- [[BOOTDISK_INFORMATION.SystemPartitionOffset|SystemPartitionOffset]] — 시스템 파티션 오프셋
- [[BOOTDISK_INFORMATION.BootDeviceSignature|BootDeviceSignature]] — 부트 장치 시그니처
- [[BOOTDISK_INFORMATION.SystemDeviceSignature|SystemDeviceSignature]] — 시스템 장치 시그니처

## 출처

- Microsoft Learn: [BOOTDISK_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_bootdisk_information)
