---
title: "NtLockFile"
ko: "파일 바이트 범위 잠금"
kind: function
summary: "NtLockFile 루틴은 지정한 파일에 대한 바이트 범위 잠금을 요청한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[NtUnlockFile]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntlockfile"
---

## 공식 설명

> The NtLockFile routine requests a byte-range lock for the specified file.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 7 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | A handle for the file on which a byte-range lock is requested. |  |
| `Event` | in, optional | A handle to a caller-created event. |  |
| `ApcRoutine` | in, optional | A pointer to a caller-supplied APC routine that is executed after the operation completes. |  |
| `ApcContext` | in, optional | A pointer to a caller-specified context for the APC routine. |  |
| `IoStatusBlock` | out | A pointer to an IO_STATUS_BLOCK structure that contains the final status. | [[IO_STATUS_BLOCK]] |
| `ByteOffset` | in | A pointer to a variable that specifies the starting byte offset of the range to lock. |  |
| `Length` | in | A pointer to a variable that specifies the length in bytes of the range to lock. |  |
| `Key` | in | A caller-assigned value used to describe groups of related locks. |  |
| `FailImmediately` | in | If TRUE, immediately return if the file cannot be locked. |  |
| `ExclusiveLock` | in | If TRUE, byte-range lock is exclusive; otherwise, shared lock. |  |

## 반환값

The NtLockFile routine returns STATUS_SUCCESS or an appropriate error NTSTATUS value.

## 출처

- Microsoft Learn: [NtLockFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntlockfile)
