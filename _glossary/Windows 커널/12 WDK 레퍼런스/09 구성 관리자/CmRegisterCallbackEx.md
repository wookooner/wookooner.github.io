---
title: "CmRegisterCallbackEx"
ko: "레지스트리 콜백 등록"
kind: function
summary: "CmRegisterCallbackEx 루틴은 RegistryCallback 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallbackex"
---

## 공식 설명

> The CmRegisterCallbackEx routine registers a RegistryCallback routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Function` | in | A pointer to the RegistryCallback routine to register. |  |
| `Altitude` | in | A pointer to a UNICODE_STRING structure. |  |
| `Driver` | in | A pointer to the DRIVER_OBJECT structure that represents the driver. |  |
| `Context` | in, optional | A driver-defined value that the configuration manager will pass as the CallbackContext parameter to the RegistryCallback routine. |  |
| `Cookie` | out | A pointer to a LARGE_INTEGER variable that receives the value that identifies the callback routine. |  |
| `Reserved` |  |  |  |

## 반환값

CmRegisterCallbackEx returns STATUS_SUCCESS if the operation succeeds.

## 출처

- Microsoft Learn: [CmRegisterCallbackEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallbackex)
