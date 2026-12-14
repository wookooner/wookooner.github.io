---
title: "ObReferenceObjectByPointerWithTag"
ko: "포인터로 태그 지정 객체 참조"
kind: function
summary: "ObReferenceObjectByPointerWithTag 루틴은 지정한 객체의 참조 카운트를 증가시키고, 객체 참조 추적을 지원하도록 4바이트 태그 값을 객체에 기록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[_OBJECT_TYPE]]", "[[PreviousMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbypointerwithtag"
---

## 공식 설명

> The ObReferenceObjectByPointerWithTag routine increments the reference count of the specified object, and writes a four-byte tag value to the object to support object reference tracing.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in | A pointer to the object. |  |
| `DesiredAccess` | in | Specifies the types of access to the object that the caller requests. |  |
| `ObjectType` | in, optional | A pointer to an opaque structure that specifies the object type. | [[_OBJECT_TYPE]], [[_OBJECT_TYPE]], [[PreviousMode]] |
| `AccessMode` | in | Indicates the access mode to use for the access check. | [[PreviousMode]], [[PreviousMode]] |
| `Tag` | in | Specifies a four-byte, custom tag value. |  |

## 반환값

ObReferenceObjectByPointerWithTag returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [ObReferenceObjectByPointerWithTag](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbypointerwithtag)
