---
title: "ZwWriteFile"
ko: "파일 쓰기"
kind: function
summary: "ZwWriteFile 루틴은 열려 있는 파일에 데이터를 쓴다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[KeInitializeEvent]]", "[[NtCreateFile]]", "[[NtQueryInformationFile]]", "[[NtReadFile]]", "[[NtSetInformationFile]]", "[[NtWriteFile]]", "[[NtOpenFile]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwwritefile"
---

## 공식 설명

> The ZwWriteFile routine writes data to an open file.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle to the file object. | [[NtCreateFile]], [[NtOpenFile]] |
| `Event` | in, optional | Optionally, a handle to an event object to set to the signaled state after the write operation completes. |  |
| `ApcRoutine` | in, optional | This parameter is reserved. |  |
| `ApcContext` | in, optional | This parameter is reserved. |  |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the requested write operation. | [[IO_STATUS_BLOCK]] |
| `Buffer` | in | Pointer to a caller-allocated buffer that contains the data to write to the file. |  |
| `Length` | in | The size, in bytes, of the buffer pointed to by *Buffer*. |  |
| `ByteOffset` | in, optional | Pointer to a variable that specifies the starting byte offset in the file for beginning the write operation. | [[NtCreateFile]] |
| `Key` | in, optional | Device and intermediate drivers should set this pointer to NULL. |  |

## 반환값

ZwWriteFile returns STATUS_SUCCESS on success or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [ZwWriteFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwwritefile)
