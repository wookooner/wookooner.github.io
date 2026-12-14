---
title: "IoIsWdmVersionAvailable"
ko: "WDM 버전 지원 여부"
kind: function
summary: "IoIsWdmVersionAvailable 루틴은 지정한 WDM 버전을 운영 체제가 지원하는지 확인한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[RtlIsNtDdiVersionAvailable]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioiswdmversionavailable"
---

## 공식 설명

> The IoIsWdmVersionAvailable routine checks whether a given WDM version is supported by the operating system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MajorVersion` | in | Specifies the major version number of WDM that is requested. |  |
| `MinorVersion` | in | Specifies the minor version number of WDM that is requested. |  |

## 반환값

IoIsWdmVersionAvailable returns TRUE if the version of WDM that the operating system provides is greater than or equal to the version number of WDM being requested.

## 출처

- Microsoft Learn: [IoIsWdmVersionAvailable](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioiswdmversionavailable)
