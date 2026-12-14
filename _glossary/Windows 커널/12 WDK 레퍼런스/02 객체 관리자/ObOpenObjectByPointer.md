---
title: "ObOpenObjectByPointer"
ko: "포인터로 객체 열기"
kind: function
summary: "ObOpenObjectByPointer 함수는 포인터로 참조되는 객체를 열고 해당 객체에 대한 핸들을 반환한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
related: ["[[ACCESS_STATE]]", "[[ObfReferenceObject]]", "[[ObReferenceObjectByHandle]]", "[[ObReferenceObjectByPointer]]", "[[ZwClose]]", "[[AccessMode]]", "[[IO_STACK_LOCATION]]", "[[IRP_MJ_* 코드]]", "[[ACCESS_MASK]]", "[[PreviousMode]]", "[[_OBJECT_TYPE]]", "[[OB_PRE_CREATE_HANDLE_INFORMATION]]", "[[POB_PRE_OPERATION_CALLBACK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obopenobjectbypointer"
---

## 공식 설명

> The ObOpenObjectByPointer function opens an object referenced by a pointer and returns a handle to the object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in | Pointer to the object to be opened. |  |
| `HandleAttributes` | in | Bitmask of flags specifying the desired attributes for the object handle. | [[AccessMode]] |
| `PassedAccessState` | in, optional | Pointer to an ACCESS_STATE structure containing the object's subject context, granted access types, and remaining desired access types. | [[ACCESS_STATE]], [[IO_STACK_LOCATION]], [[IRP_MJ_* 코드]] |
| `DesiredAccess` | in | ACCESS_MASK value specifying the desired access to the object. | [[ACCESS_MASK]] |
| `ObjectType` | in, optional | Pointer to the object type. | [[AccessMode]], [[PreviousMode]], [[_OBJECT_TYPE]] |
| `AccessMode` | in | Access mode to be used for the access check. | [[OB_PRE_CREATE_HANDLE_INFORMATION]], [[POB_PRE_OPERATION_CALLBACK]], [[PreviousMode]], [[PreviousMode]], [[AccessMode]] |
| `Handle` | out | Pointer to a caller-allocated variable that receives a handle to the object. |  |

## 반환값

ObOpenObjectByPointer returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following: | Return code | Description | | ----------- | ----------- | | STATUS_ACCESS_DENIED | The caller did not have the required access to open a handle for the object.

## 출처

- Microsoft Learn: [ObOpenObjectByPointer](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obopenobjectbypointer)
