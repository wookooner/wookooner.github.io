---
title: "NtCreateSectionEx"
ko: "섹션 객체 생성(확장)"
kind: function
summary: "섹션 객체를 생성한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[ZwClose]]", "[[ZwMapViewOfSection]]", "[[ZwOpenSection]]", "[[ZwUnmapViewOfSection]]", "[[NtCreateSection]]", "[[ACCESS_MASK]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatesectionex"
---

## 공식 설명

> Creates a section object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1803 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionHandle` | out | Pointer to a HANDLE variable that receives a handle to the section object. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. | [[ACCESS_MASK]] |
| `ObjectAttributes` | in, optional | Pointer to an OBJECT_ATTRIBUTES structure that specifies the object name and other attributes. | [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]] |
| `MaximumSize` | in, optional | Specifies the maximum size, in bytes, of the section. | [[NtCreateSection]] |
| `SectionPageProtection` | in | Specifies the protection to place on each page in the section. |  |
| `AllocationAttributes` | in | Specifies a bitmask of SEC_*XXX* flags that determines the allocation attributes of the section. |  |
| `FileHandle` | in, optional | Optionally specifies a handle for an open file object. |  |
| `ExtendedParameters` | in/out | A pointer to an array of MEM_EXTENDED_PARAMETER structures the contains the extended parameters to create the section. |  |
| `ExtendedParameterCount` |  |  |  |

## 반환값

NtCreateSectionEx returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [NtCreateSectionEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatesectionex)
