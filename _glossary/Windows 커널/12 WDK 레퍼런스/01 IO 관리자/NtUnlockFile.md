---
title: "NtUnlockFile"
ko: "파일 바이트 범위 잠금 해제"
kind: function
summary: "NtUnlockFile 루틴은 파일의 바이트 범위 잠금을 해제한다. 호출이 사용자 모드에서 발생하면 ZwUnlockFile 대신 NtUnlockFile이라는 이름을 사용한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[NtLockFile]]", "[[ZwUnlockFile]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntunlockfile"
---

## 공식 설명

> The NtUnlockFile routine in unlocks a byte-range lock in a file. If the call is in user mode, use the name NtUnlockFile instead of ZwUnlockFile.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 7 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | A handle for the file object that represents the file whose byte range is to be unlocked. |  |
| `IoStatusBlock` | out | A pointer to an IO_STATUS_BLOCK structure that contains the final status. | [[IO_STATUS_BLOCK]] |
| `ByteOffset` | in | A pointer to a variable that specifies the starting byte offset for the byte range to be unlocked. |  |
| `Length` | in | A pointer to a variable that specifies the length, in bytes, of the byte range to unlock. |  |
| `Key` | in | The caller-assigned value used to describe groups of related locks. |  |

## 반환값

The NtUnlockFile routine returns STATUS_SUCCESS on success or an appropriate NTSTATUS value.

## 출처

- Microsoft Learn: [NtUnlockFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntunlockfile)
