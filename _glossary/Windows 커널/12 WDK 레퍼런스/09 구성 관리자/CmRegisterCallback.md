---
title: "CmRegisterCallback"
ko: "레지스트리 콜백 등록(구형)"
kind: function
summary: "CmRegisterCallback 루틴은 Windows Vista 이후 운영 체제 버전에서는 사용되지 않으며 대신 CmRegisterCallbackEx를 사용해야 한다. CmRegisterCallback 루틴은 RegistryCallback 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallback"
---

## 공식 설명

> The CmRegisterCallback routine is obsolete for Windows Vista and later operating system versions. Use CmRegisterCallbackEx instead.The CmRegisterCallback routine registers a RegistryCallback routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Function` | in | A pointer to the RegistryCallback routine to register. |  |
| `Context` | in, optional | A driver-defined value that the configuration manager will pass as the CallbackContext parameter to the RegistryCallback routine |  |
| `Cookie` | out | A pointer to a LARGE_INTEGER variable that receives the value that identifies the callback routine. |  |

## 반환값

CmRegisterCallback returns STATUS_SUCCESS if the operation succeeds or the appropriate NTSTATUS error code if it fails.

## 출처

- Microsoft Learn: [CmRegisterCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallback)
