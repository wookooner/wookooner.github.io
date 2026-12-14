---
title: "VPB.Flags"
ko: "VPB 플래그"
kind: field
summary: "VPB_MOUNTED는 I/O 관리자가 파일 시스템이 논리 볼륨을 마운트했음을 나타내기 위해 설정하는 비트이다. VPB_LOCKED는 논리 볼륨을 마운트한 파일 시스템 드라이버가 설정하거나 해제할 수 있는 비트이다."
defined_in: "VPB의 필드 (wdm.h)"
related: ["[[VPB]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_vpb"
---

## 공식 설명

> | Value | Meaning | |---|---| | VPB_MOUNTED | This bit is set by the I/O manager to indicate that the file system has mounted the logical volume. | | VPB_LOCKED | This bit can be set or cleared by the file system driver that has mounted the logical volume.

- 소속: [[VPB]] (`wdm.h`)

## 출처

- Microsoft Learn: [VPB](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_vpb)
