---
title: "ZwQueryDirectoryFileEx"
ko: "디렉터리 파일 정보 조회(확장)"
kind: function
summary: "ZwQueryDirectoryFileEx 함수에 대한 설명이다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[FILE_OBJECTID_INFORMATION]]", "[[ZwCreateFile]]", "[[NtOpenFile]]", "[[NtCreateFile]]", "[[IO_STATUS_BLOCK]]", "[[NtQueryDirectoryFileEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwquerydirectoryfileex"
---

## 공식 설명

> Learn more about the ZwQueryDirectoryFileEx function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | A handle returned by ZwCreateFile or ZwOpenFile for the file object that represents the directory for which information is being requested. | [[NtCreateFile]], [[NtOpenFile]], [[ZwCreateFile]], [[NtOpenFile]] |
| `Event` | in, optional | An optional handle for a caller-created event. |  |
| `ApcRoutine` | in, optional | An address of an optional, caller-supplied APC routine to be called when the requested operation completes. |  |
| `ApcContext` | in, optional | An optional pointer to a caller-determined context area if the caller supplies an APC or if an I/O completion object is associated with the file object. |  |
| `IoStatusBlock` | out | A pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the operation. | [[IO_STATUS_BLOCK]] |
| `FileInformation` | out | A pointer to an output buffer that receives the desired information about the file. |  |
| `Length` | in | The size, in bytes, of the buffer pointed to by FileInformation. |  |
| `FileInformationClass` | in | The type of information to be returned about files in the directory. | [[NtQueryDirectoryFileEx]] |
| `QueryFlags` | in | One or more of the flags contained in SL_QUERY_DIRECTORY_MASK. | [[NtQueryDirectoryFileEx]] |
| `FileName` | in, optional | An optional pointer to a caller-allocated Unicode string containing the name of a file (or multiple files, if wildcards are used) within the directory specified by FileHandle. |  |

## 반환값

ZwQueryDirectoryFileEx returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwQueryDirectoryFileEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwquerydirectoryfileex)
