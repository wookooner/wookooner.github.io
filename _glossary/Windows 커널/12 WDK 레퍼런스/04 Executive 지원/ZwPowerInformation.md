---
title: "ZwPowerInformation"
ko: "시스템 전원 정보 설정/조회"
kind: function
summary: "ZwPowerInformation 루틴은 시스템 전원 정보를 설정하거나 가져온다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwpowerinformation"
---

## 공식 설명

> The ZwPowerInformation routine sets or retrieves system power information.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Ntoskrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 8 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InformationLevel` | in | Specifies the requested information level, which indicates the specific power information to be set or retrieved. |  |
| `InputBuffer` | in, optional | Pointer to a caller-allocated input buffer. |  |
| `InputBufferLength` | in | Size, in bytes, of the buffer at InputBuffer. |  |
| `OutputBuffer` | out, optional | A pointer to an output buffer. |  |
| `OutputBufferLength` | in | Size, in bytes, of the output buffer. |  |

## 반환값

Returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [ZwPowerInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwpowerinformation)
