---
title: "PshedIsSystemWheaEnabled"
ko: "WHEA 활성화 여부 확인"
kind: function
summary: "PshedIsSystemWheaEnabled 함수는 시스템이 WHEA를 사용하도록 설정되어 있는지를 나타내는 Boolean 값을 반환한다."
defined_in: "ntddk.h · Pshed.dll"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedissystemwheaenabled"
---

## 공식 설명

> The PshedIsSystemWheaEnabled function returns a Boolean value that indicates whether the system is WHEA-enabled.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | Pshed.lib · Pshed.dll |
| 최소 지원 | Supported in Windows Server 2008, Windows Vista SP1, and later versions of Windows. |

## 반환값

A Boolean value that indicates whether the system is WHEA-enabled.

## 출처

- Microsoft Learn: [PshedIsSystemWheaEnabled](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedissystemwheaenabled)
