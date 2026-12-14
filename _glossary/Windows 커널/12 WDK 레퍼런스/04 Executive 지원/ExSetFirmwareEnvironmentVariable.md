---
title: "ExSetFirmwareEnvironmentVariable"
ko: "펌웨어 환경 변수 설정"
kind: function
summary: "ExSetFirmwareEnvironmentVariable 루틴은 지정한 시스템 펌웨어 환경 변수의 값을 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetfirmwareenvironmentvariable"
---

## 공식 설명

> The ExSetFirmwareEnvironmentVariable routine sets the value of the specified system firmware environment variable.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `VariableName` | in | A pointer to a UNICODE_STRING structure that contains the name of the specified environment variable. |  |
| `VendorGuid` | in | A pointer to a GUID that identifies the vendor associated with the specified environment variable. |  |
| `Value` | in | A pointer to a caller-allocated buffer that contains the data value to write to the specified environment variable. |  |
| `ValueLength` | in | The size, in bytes, of the data value contained in the Value buffer. |  |
| `Attributes` | in | The attributes to assign to the specified environment variable. |  |

## 반환값

ExSetFirmwareEnvironmentVariable returns STATUS_SUCCESS if it is successful.

## 출처

- Microsoft Learn: [ExSetFirmwareEnvironmentVariable](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetfirmwareenvironmentvariable)
