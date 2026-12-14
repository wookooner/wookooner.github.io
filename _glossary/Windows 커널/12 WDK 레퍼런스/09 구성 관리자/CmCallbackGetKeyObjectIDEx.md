---
title: "CmCallbackGetKeyObjectIDEx"
ko: "키 객체 ID 조회(Ex)"
kind: function
summary: "CmCallbackGetKeyObjectIDEx 루틴은 지정된 레지스트리 키 객체와 연결된 고유 식별자와 객체 이름을 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[CmCallbackGetKeyObjectID]]", "[[CmCallbackReleaseKeyObjectIDEx]]", "[[CmRegisterCallback]]", "[[CmRegisterCallbackEx]]", "[[EX_CALLBACK_FUNCTION]]", "[[UNICODE_STRING]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmcallbackgetkeyobjectidex"
---

## 공식 설명

> The CmCallbackGetKeyObjectIDEx routine retrieves the unique identifier and object name that are associated with a specified registry key object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Cookie` | in | A cookie value that represents the caller's registration to receive registry filter callbacks. | [[CmRegisterCallback]], [[CmRegisterCallbackEx]] |
| `Object` | in | A pointer to the registry key object. | [[EX_CALLBACK_FUNCTION]] |
| `ObjectID` | out, optional | A pointer to a location that receives a pointer to the key identifier for the registry key that *Object* represents. |  |
| `ObjectName` | out, optional | A pointer to a location that receives a pointer to a UNICODE_STRING structure. | [[CmCallbackReleaseKeyObjectIDEx]], [[UNICODE_STRING]] |
| `Flags` | in | Reserved. |  |

## 반환값

CmCallbackGetKeyObjectIDEx returns STATUS_SUCCESS if the operation succeeds.

## 출처

- Microsoft Learn: [CmCallbackGetKeyObjectIDEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmcallbackgetkeyobjectidex)
