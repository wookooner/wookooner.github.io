---
title: "NtReadFile"
ko: "파일 읽기"
kind: function
summary: "NtReadFile 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[KeInitializeEvent]]", "[[NtCreateFile]]", "[[NtQueryInformationFile]]", "[[NtSetInformationFile]]", "[[NtWriteFile]]", "[[NtOpenFile]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntreadfile"
---

## 공식 설명

> Learn more about the NtReadFile routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle to the file object. | [[NtCreateFile]], [[NtOpenFile]] |
| `Event` | in, optional | Optionally, a handle to an event object to set to the signaled state after the read operation completes. |  |
| `ApcRoutine` | in, optional | This parameter is reserved. |  |
| `ApcContext` | in, optional | This parameter is reserved. |  |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the requested read operation. | [[IO_STATUS_BLOCK]] |
| `Buffer` | out | Pointer to a caller-allocated buffer that receives the data read from the file. |  |
| `Length` | in | The size, in bytes, of the buffer pointed to by Buffer. |  |
| `ByteOffset` | in, optional | Pointer to a variable that specifies the starting byte offset in the file where the read operation will begin. | [[NtCreateFile]] |
| `Key` | in, optional | Device and intermediate drivers should set this pointer to NULL. |  |

## 반환값

NtReadFile returns either STATUS_SUCCESS or the appropriate NTSTATUS error code.

## 출처

- Microsoft Learn: [NtReadFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntreadfile)
