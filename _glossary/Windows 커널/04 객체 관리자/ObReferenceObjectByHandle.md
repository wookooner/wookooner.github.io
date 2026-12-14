---
title: "ObReferenceObjectByHandle"
ko: "핸들로 객체 참조 얻기"
kind: function
summary: "핸들에서 객체 포인터를 얻는 함수. 객체 종류와 접근 권한을 검사하고 참조 카운트를 올린다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[HANDLE]]", "[[ObDereferenceObject]]", "[[OBJECT_TYPE]]", "[[PreviousMode]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- `ObReferenceObjectByHandle(Handle, DesiredAccess, ObjectType, AccessMode, &Object, NULL);`
- `ObjectType`: 기대하는 종류(예: `*PsProcessType`). → [[OBJECT_TYPE]]
- `AccessMode`: `UserMode`면 핸들의 GrantedAccess가 `DesiredAccess`를 포함하는지 검사하고, 커널 핸들을 거부한다. 보통 `Irp->RequestorMode` 또는 `ExGetPreviousMode()`를 넘긴다. → [[PreviousMode]]
- 성공하면 참조 +1 → 다 쓰면 [[ObDereferenceObject]].

## 헷갈리는 점

- 사용자에게 받은 핸들에 `KernelMode`를 넘기면 권한 검사가 빠진다 → [[Access mode mismatch]].
- `ObjectType`을 `NULL`로 넘기면 종류 검사도 빠진다 → [[Type confusion]] 위험.

## 공식 레퍼런스 (Microsoft Learn)

> The ObReferenceObjectByHandle routine provides access validation on the object handle, and, if access can be granted, returns the corresponding pointer to the object's body.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | Specifies an open handle for an object. |  |
| `DesiredAccess` | in | Specifies the requested types of access to the object. |  |
| `ObjectType` | in, optional | Pointer to the object type. *ObjectType* can be \*ExEventObjectType, \*ExSemaphoreObjectType, \*IoFileObjectType, \*PsProcessType, \*PsThreadType, \*SeTokenObjectType, \*TmEnlistmentObjectType,… |  |
| `AccessMode` | in | Specifies the access mode to use for the access check. | [[PreviousMode]], [[PreviousMode]] |
| `Object` | out | Pointer to a variable that receives a pointer to the object's body. |  |
| `HandleInformation` | out, optional | Drivers set this to NULL. |  |

### 반환값

ObReferenceObjectByHandle returns STATUS_SUCCESS if the call is successful.

### 출처

- Microsoft Learn: [ObReferenceObjectByHandle](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle)
