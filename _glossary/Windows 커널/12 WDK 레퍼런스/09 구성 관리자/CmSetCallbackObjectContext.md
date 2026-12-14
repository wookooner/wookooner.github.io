---
title: "CmSetCallbackObjectContext"
ko: "콜백 객체 컨텍스트 설정"
kind: function
summary: "CmSetCallbackObjectContext 루틴은 지정된 컨텍스트 정보를 지정된 레지스트리 객체에 연결한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[CmRegisterCallbackEx]]", "[[CmUnRegisterCallback]]", "[[REG_CREATE_KEY_INFORMATION]]", "[[EX_CALLBACK_FUNCTION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmsetcallbackobjectcontext"
---

## 공식 설명

> The CmSetCallbackObjectContext routine associates specified context information with a specified registry object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in, out | A pointer to the registry key object that the driver is providing context information for. | [[REG_CREATE_KEY_INFORMATION]] |
| `Cookie` | in | A pointer to a LARGE_INTEGER value that identifies the callback routine to associate the context with. | [[CmRegisterCallbackEx]] |
| `NewContext` | in | A pointer to driver-defined context information. |  |
| `OldContext` | out, optional | A pointer to a location that receives a pointer to context information that the driver previously associated with the specified object and cookie. |  |

## 반환값

CmSetCallbackObjectContext returns STATUS_SUCCESS or another appropriate NTSTATUS-typed value.

## 출처

- Microsoft Learn: [CmSetCallbackObjectContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmsetcallbackobjectcontext)
