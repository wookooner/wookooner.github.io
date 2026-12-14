---
title: "ObReferenceObjectByHandleWithTag"
ko: "핸들로 태그 지정 객체 참조"
kind: function
summary: "ObReferenceObjectByHandleWithTag 루틴은 지정한 핸들로 식별되는 객체의 참조 카운트를 증가시키고, 객체 참조 추적을 지원하도록 4바이트 태그 값을 객체에 기록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ObDereferenceObjectDeferDeleteWithTag]]", "[[ObDereferenceObjectWithTag]]", "[[ObReferenceObjectByHandle]]", "[[ZwClose]]", "[[_OBJECT_TYPE]]", "[[PreviousMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandlewithtag"
---

## 공식 설명

> The ObReferenceObjectByHandleWithTag routine increments the reference count of the object that is identified by the specified handle, and writes a four-byte tag value to the object to support object reference tracing.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | Specifies an open handle for an object. |  |
| `DesiredAccess` | in | Specifies the types of access to the object that the caller requests. |  |
| `ObjectType` | in, optional | A pointer to an opaque structure that specifies the object type. | [[_OBJECT_TYPE]], [[_OBJECT_TYPE]] |
| `AccessMode` | in | Specifies the access mode to use for the access check. | [[PreviousMode]], [[PreviousMode]] |
| `Tag` | in | Specifies a four-byte, custom tag value. |  |
| `Object` | out | A pointer to a variable into which the routine writes a pointer to the object. | [[_OBJECT_TYPE]], [[_OBJECT_TYPE]] |
| `HandleInformation` | out, optional | Drivers set this parameter to NULL. |  |

## 반환값

ObReferenceObjectByHandleWithTag returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [ObReferenceObjectByHandleWithTag](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandlewithtag)
