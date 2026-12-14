---
title: "NtCopyFileChunk"
ko: "파일 청크 복사"
kind: function
summary: "NtCopyFileChunk 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IO_STATUS_BLOCK]]", "[[NtCreateFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcopyfilechunk"
---

## 공식 설명

> Learn more about the NtCopyFileChunk function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 11, version 22H2 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SourceHandle` | in | The HANDLE of the source file to be read. |  |
| `DestHandle` | in | The HANDLE of the destination file. |  |
| `Event` | in, optional | An optional event to be signaled when the copy operation is complete. |  |
| `IoStatusBlock` | out | A pointer to an IO_STATUS_BLOCK structure that receives the final completion status and other information about the copy operation. | [[IO_STATUS_BLOCK]] |
| `Length` | in | The length of the data to copy, in bytes. |  |
| `SourceOffset` | in | The starting byte offset within the source file to begin the read operation. |  |
| `DestOffset` | in | The starting byte offset within the destination file to begin the write operation. |  |
| `SourceKey` | in, optional | An optional key to be used if there are oplocks associated with the source file. |  |
| `DestKey` | in, optional | An optional key to be used if there are oplocks associated with the destination file. |  |
| `Flags` | in | Optional flags. |  |

## 반환값

NtCopyFileChunk returns STATUS_SUCCESS if the copy is successfully completed, or an NTSTATUS code such as one of the following: | Code | Meaning | | ---- | ------- | | STATUS_PENDING | The copy is in progress.

## 출처

- Microsoft Learn: [NtCopyFileChunk](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcopyfilechunk)
