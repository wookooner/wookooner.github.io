---
title: "NtCreateSection"
ko: "섹션 생성"
kind: function
summary: "NtCreateSection 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[ZwClose]]", "[[ZwMapViewOfSection]]", "[[ZwOpenSection]]", "[[ZwUnmapViewOfSection]]", "[[ACCESS_MASK]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatesection"
---

## 공식 설명

> Learn about the NtCreateSection function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionHandle` | out | Pointer to a HANDLE variable that receives a handle to the section object. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. | [[ACCESS_MASK]] |
| `ObjectAttributes` | in, optional | Pointer to an OBJECT_ATTRIBUTES structure that specifies the object name and other attributes. | [[OBJECT_ATTRIBUTES]], [[OBJECT_ATTRIBUTES]] |
| `MaximumSize` | in, optional | Specifies the maximum size, in bytes, of the section. |  |
| `SectionPageProtection` | in | Specifies the protection to place on each page in the section. |  |
| `AllocationAttributes` | in | Specifies a bitmask of SEC_*XXX* flags that determines the allocation attributes of the section. |  |
| `FileHandle` | in, optional | Optionally specifies a handle for an open file object. |  |

## 반환값

NtCreateSection returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [NtCreateSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcreatesection)
