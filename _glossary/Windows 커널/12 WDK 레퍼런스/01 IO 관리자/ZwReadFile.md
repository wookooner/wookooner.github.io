---
title: "ZwReadFile"
ko: "파일 읽기"
kind: function
summary: "wdm.h의 ZwReadFile 루틴은 열려 있는 파일에서 데이터를 읽으며, 호출자는 먼저 ZwCreateFile을 호출해 두어야 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[KeInitializeEvent]]", "[[NtCreateFile]]", "[[NtQueryInformationFile]]", "[[NtSetInformationFile]]", "[[NtWriteFile]]", "[[NtReadFile]]", "[[NtOpenFile]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwreadfile"
---

## 공식 설명

> The ZwReadFile routine in wdm.h reads data from an open file. Callers of ZwReadFile must have already called ZwCreateFile.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle to the file object. | [[NtCreateFile]], [[NtOpenFile]] |
| `Event` | in, optional | Optionally, a handle to an event object to set to the signaled state after the read operation completes. |  |
| `ApcRoutine` | in, optional | This parameter is reserved. |  |
| `ApcContext` | in, optional | This parameter is reserved. |  |
| `IoStatusBlock` | out | Pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the requested read operation. | [[IO_STATUS_BLOCK]] |
| `Buffer` | out | Pointer to a caller-allocated buffer that receives the data read from the file. |  |
| `Length` | in | The size, in bytes, of the buffer pointed to by *Buffer*. |  |
| `ByteOffset` | in, optional | Pointer to a variable that specifies the starting byte offset in the file where the read operation will begin. | [[NtCreateFile]] |
| `Key` | in, optional | Device and intermediate drivers should set this pointer to NULL. |  |

## 반환값

ZwReadFile returns either STATUS_SUCCESS or the appropriate NTSTATUS error code.

## 출처

- Microsoft Learn: [ZwReadFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwreadfile)
