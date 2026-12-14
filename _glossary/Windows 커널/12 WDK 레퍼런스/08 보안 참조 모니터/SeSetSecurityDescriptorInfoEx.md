---
title: "SeSetSecurityDescriptorInfoEx"
ko: "보안 설명자 정보 설정(확장)"
kind: function
summary: "SeSetSecurityDescriptorInfoEx 함수에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Security Reference Monitor]]"
related: ["[[ACL]]", "[[GENERIC_MAPPING]]", "[[RtlCreateSecurityDescriptor]]", "[[RtlCreateSecurityDescriptorRelative]]", "[[RtlLengthSecurityDescriptor]]", "[[RtlSetDaclSecurityDescriptor]]", "[[RtlSetOwnerSecurityDescriptor]]", "[[RtlValidSecurityDescriptor]]", "[[보안 설명자]]", "[[SeQuerySecurityDescriptorInfo]]", "[[SeSetSecurityDescriptorInfo]]", "[[POOL_TYPE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sesetsecuritydescriptorinfoex"
---

## 공식 설명

> Learn more about the SeSetSecurityDescriptorInfoEx function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Object` | in, optional | Pointer to the object whose security descriptor is to be modified. |  |
| `SecurityInformation` | in | Pointer to a value specifying which security information is to be set. |  |
| `ModificationDescriptor` |  |  |  |
| `ObjectsSecurityDescriptor` | in, out | Pointer to a pointer to the object's security descriptor. |  |
| `AutoInheritFlags` | in | Bitmask that controls automatic inheritance of ACEs. |  |
| `PoolType` | in | Specifies the pool type to use when allocating a new security descriptor, which can be one of the following: * NonPagedPool * PagedPool * NonPagedPoolCacheAligned * PagedPoolCacheAligned Usually, a caller specifies… | [[POOL_TYPE]], [[POOL_TYPE]] |
| `GenericMapping` | in | Pointer to a GENERIC_MAPPING structure that specifies the mapping of generic to specific and standard access types for the object being accessed. |  |

## 반환값

| Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The object's security descriptor was successfully modified. | | STATUS_BAD_DESCRIPTOR_FORMAT | The provided object's security descriptor was not in self-relative format. | | STATUS_NO_SECURITY_ON_OBJECT | The object…

## 출처

- Microsoft Learn: [SeSetSecurityDescriptorInfoEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-sesetsecuritydescriptorinfoex)
