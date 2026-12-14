---
title: "CmUnRegisterCallback"
ko: "레지스트리 콜백 등록 해제"
kind: function
summary: "CmUnRegisterCallback 루틴은 CmRegisterCallback 또는 CmRegisterCallbackEx 루틴이 이전에 등록한 RegistryCallback 루틴의 등록을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[CmRegisterCallback]]", "[[CmRegisterCallbackEx]]", "[[EX_CALLBACK_FUNCTION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmunregistercallback"
---

## 공식 설명

> The CmUnRegisterCallback routine unregisters a RegistryCallback routine that a CmRegisterCallback or CmRegisterCallbackEx routine previously registered.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Cookie` | in | A LARGE_INTEGER value that identifies the callback routine to unregister. | [[CmRegisterCallback]] |

## 반환값

CmUnRegisterCallback returns STATUS_SUCCESS if it succeeds or the appropriate NTSTATUS error code if it fails.

## 출처

- Microsoft Learn: [CmUnRegisterCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmunregistercallback)
