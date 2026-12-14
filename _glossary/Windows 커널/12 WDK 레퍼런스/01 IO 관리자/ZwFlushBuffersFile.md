---
title: "ZwFlushBuffersFile"
ko: "파일 버퍼 플러시"
kind: function
summary: "ZwFlushBuffersFile 루틴은 파일 시스템 필터 드라이버가 지정한 파일에 대한 플러시 요청을 파일 시스템에 보내기 위해 호출한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwflushbuffersfile"
---

## 공식 설명

> The ZwFlushBuffersFile routine is called by a file system filter driver to send a flush request for the specified file to the file system.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows Vista |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle returned by ZwCreateFile or ZwOpenFile for the file whose buffers will be flushed. |  |
| `IoStatusBlock` | out | Address of the caller's I/O status block. |  |

## 반환값

ZwFlushBuffersFile returns STATUS_SUCCESS or an appropriate NTSTATUS value, such as one of the following: Return code Description STATUS_MEDIA_WRITE_PROTECTED The file resides on a write-protected volume; this is an error code.

## 출처

- Microsoft Learn: [ZwFlushBuffersFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwflushbuffersfile)
