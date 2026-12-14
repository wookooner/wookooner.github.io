---
title: "ZwCreateSection"
ko: "섹션 객체 생성"
kind: function
summary: "섹션 객체를 만든다. 반환된 핸들이 더 이상 쓰이지 않으면 드라이버가 닫아야 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ZwClose]]", "[[ZwMapViewOfSection]]", "[[ZwOpenSection]]", "[[ZwUnmapViewOfSection]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatesection"
---

## 공식 설명

> The ZwCreateSection routine in wdm.h creates a section object. Once the handle pointed to is no longer in use, the driver must close it.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionHandle` | out | Pointer to a HANDLE variable that receives a handle to the section object. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. |  |
| `ObjectAttributes` | in, optional | Pointer to an OBJECT_ATTRIBUTES structure that specifies the object name and other attributes. | [[OBJECT_ATTRIBUTES]] |
| `MaximumSize` | in, optional | Specifies the maximum size, in bytes, of the section. |  |
| `SectionPageProtection` | in | Specifies the protection to place on each page in the section. |  |
| `AllocationAttributes` | in | Specifies a bitmask of SEC_*XXX* flags that determines the allocation attributes of the section. |  |
| `FileHandle` | in, optional | Optionally specifies a handle for an open file object. |  |

## 반환값

ZwCreateSection returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [ZwCreateSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatesection)
