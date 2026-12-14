---
title: "CmCallbackGetKeyObjectID"
ko: "키 객체 ID 조회"
kind: function
summary: "CmCallbackGetKeyObjectID 루틴은 지정된 레지스트리 키 객체와 연결된 고유 식별자와 객체 이름을 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Configuration Manager]]"
related: ["[[CmCallbackGetKeyObjectIDEx]]", "[[CmRegisterCallback]]", "[[CmRegisterCallbackEx]]", "[[EX_CALLBACK_FUNCTION]]", "[[UNICODE_STRING]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmcallbackgetkeyobjectid"
---

## 공식 설명

> The CmCallbackGetKeyObjectID routine retrieves the unique identifier and object name that are associated with a specified registry key object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Cookie` | in | The cookie value that the driver previously obtained by calling the CmRegisterCallback or CmRegisterCallbackEx routine. | [[CmRegisterCallback]], [[CmRegisterCallbackEx]] |
| `Object` | in | The pointer value that the driver's RegistryCallback callback routine received in the Object member of one of the REG_*XXX*_KEY_INFORMATION structures. > [!WARNING] > In certain circumstances registry callback… | [[EX_CALLBACK_FUNCTION]] |
| `ObjectID` | out, optional | A pointer to a location that receives a pointer to the unique identifier that represents the registry key that *Object* specifies. |  |
| `ObjectName` | out, optional | A pointer to a location that receives a pointer to a UNICODE_STRING structure. | [[UNICODE_STRING]] |

## 반환값

CmCallbackGetKeyObjectID returns STATUS_SUCCESS if the operation succeeds.

## 출처

- Microsoft Learn: [CmCallbackGetKeyObjectID](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmcallbackgetkeyobjectid)
