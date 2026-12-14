---
title: "NtWriteFile"
ko: "파일 쓰기"
kind: function
summary: "NtWriteFile 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[KeInitializeEvent]]", "[[NtCreateFile]]", "[[NtQueryInformationFile]]", "[[NtReadFile]]", "[[NtSetInformationFile]]", "[[ZwWriteFile]]", "[[NtOpenFile]]", "[[IO_STATUS_BLOCK]]", "[[ACCESS_MASK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntwritefile"
---

## 공식 설명

> Learn more about the NtWriteFile routine.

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
| `Event` | in, optional | Optionally, a handle to an event object to set to the signaled state after the write operation completes. |  |
| `ApcRoutine` | in, optional | This parameter is reserved. |  |
| `ApcContext` | in, optional | This parameter is reserved. |  |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the requested write operation. | [[IO_STATUS_BLOCK]] |
| `Buffer` | in | Pointer to a caller-allocated buffer that contains the data to write to the file. |  |
| `Length` | in | The size, in bytes, of the buffer pointed to by Buffer. |  |
| `ByteOffset` | in, optional | Pointer to a variable that specifies the starting byte offset in the file for beginning the write operation. | [[NtCreateFile]], [[ACCESS_MASK]] |
| `Key` | in, optional | Device and intermediate drivers should set this pointer to NULL. |  |

## 반환값

NtWriteFile returns STATUS_SUCCESS on success or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [NtWriteFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntwritefile)
