---
title: "NtPowerInformation"
ko: "시스템 전원 정보 설정/조회"
kind: function
summary: "ZwPowerInformation 루틴(wdm.h)이 시스템 전원 정보를 설정하거나 가져오는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ntpowerinformation"
---

## 공식 설명

> Learn how the ZwPowerInformation routine (wdm.h) sets or retrieves system power information.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Ntoskrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 8 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InformationLevel` | in | Specifies the requested information level, which indicates the specific power information to be set or retrieved. |  |
| `InputBuffer` | in, optional | Pointer to a caller-allocated input buffer. |  |
| `InputBufferLength` | in | Size, in bytes, of the buffer at *InputBuffer*. |  |
| `OutputBuffer` | out, optional | A pointer to an output buffer. |  |
| `OutputBufferLength` | in | Size, in bytes, of the output buffer. |  |

## 반환값

Returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [NtPowerInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ntpowerinformation)
