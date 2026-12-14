---
title: "ExGetFirmwareEnvironmentVariable"
ko: "펌웨어 환경 변수 조회"
kind: function
summary: "ExGetFirmwareEnvironmentVariable 루틴은 지정한 시스템 펌웨어 환경 변수의 값을 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
related: ["[[UNICODE_STRING]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetfirmwareenvironmentvariable"
---

## 공식 설명

> The ExGetFirmwareEnvironmentVariable routine gets the value of the specified system firmware environment variable.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `VariableName` | in | A pointer to a UNICODE_STRING structure that contains the name of the specified environment variable. | [[UNICODE_STRING]] |
| `VendorGuid` | in | A pointer to a GUID that identifies the vendor associated with the specified environment variable. |  |
| `Value` | out, optional | A pointer to a caller-allocated buffer to which the routine writes the value of the specified environment variable. |  |
| `ValueLength` | in, out | A pointer to a location that contains the buffer size. |  |
| `Attributes` | out, optional | A pointer to a location to which the routine writes the attributes of the specified environment variable. |  |

## 반환값

ExGetFirmwareEnvironmentVariable returns STATUS_SUCCESS if it is successful.

## 출처

- Microsoft Learn: [ExGetFirmwareEnvironmentVariable](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetfirmwareenvironmentvariable)
