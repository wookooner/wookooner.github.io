---
title: "ObReferenceObjectByPointer"
ko: "포인터로 객체 참조"
kind: function
summary: "ObReferenceObjectByPointer 루틴은 지정한 객체의 포인터 참조 카운트를 증가시킨다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ObDereferenceObject]]", "[[ObfReferenceObject]]", "[[ObReferenceObjectByHandle]]", "[[ZwClose]]", "[[_OBJECT_TYPE]]", "[[PreviousMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbypointer"
---

## 공식 설명

> The ObReferenceObjectByPointer routine increments the pointer reference count for a given object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in | Pointer to the object's body. |  |
| `DesiredAccess` | in | Specifies a mask representing the requested access to the object. |  |
| `ObjectType` | in, optional | Pointer to the object type. *ObjectType* can be *ExEventObjectType, *ExSemaphoreObjectType, *IoFileObjectType, *PsProcessType, *PsThreadType, *SeTokenObjectType, *TmEnlistmentObjectType, *TmResourceManagerObjectType,… | [[_OBJECT_TYPE]], [[_OBJECT_TYPE]], [[PreviousMode]] |
| `AccessMode` | in | Indicates the access mode to use for the access check. | [[PreviousMode]], [[PreviousMode]] |

## 반환값

ObReferenceObjectByPointer returns STATUS_SUCCESS when the routine has successfully incremented the reference count of the target object's body.

## 출처

- Microsoft Learn: [ObReferenceObjectByPointer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbypointer)
