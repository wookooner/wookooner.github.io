---
title: "PshedRegisterPlugin"
ko: "PSHED 플러그인 등록"
kind: function
summary: "PshedRegisterPlugin 함수는 PSHED 플러그인을 PSHED에 등록한다."
defined_in: "ntddk.h · Pshed.dll"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedregisterplugin"
---

## 공식 설명

> The PshedRegisterPlugin function registers a PSHED plug-in with the PSHED.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Pshed.lib · Pshed.dll |
| 최소 지원 | Supported in Windows Server 2008, Windows Vista SP1, and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Packet` | in, out | A pointer to an initialized WHEA_PSHED_PLUGIN_REGISTRATION_PACKET structure that describes the PSHED plug-in's registration information. |  |

## 반환값

PshedRegisterPlugin returns one of the following NTSTATUS codes: Return code Description STATUS_SUCCESS The PSHED plug-in was successfully registered.

## 출처

- Microsoft Learn: [PshedRegisterPlugin](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pshedregisterplugin)
