---
title: "ExGetFirmwareType"
ko: "펌웨어 유형 조회"
kind: function
summary: "시스템 펌웨어 유형을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode)"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetfirmwaretype"
---

## 공식 설명

> Returns the system firmware type.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 반환값

Returns a FIRMWARE_TYPE-type value that indicates the type of firmware.

## 출처

- Microsoft Learn: [ExGetFirmwareType](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetfirmwaretype)
