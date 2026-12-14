---
title: "ZwLockFile"
ko: "파일 잠금"
kind: function
summary: "ZwLockFile 루틴에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[ZwUnlockFile]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwlockfile"
---

## 공식 설명

> Learn more about the ZwLockFile routine.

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

The ZwLockFile routine returns STATUS_SUCCESS or an appropriate error NTSTATUS value such as one of the following. | Error code | Description | | ---------- | ----------- | | STATUS_INSUFFICIENT_RESOURCES | Insufficient resources exist to grant the byte-range lock for the specified file. | |…

## 출처

- Microsoft Learn: [ZwLockFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwlockfile)
