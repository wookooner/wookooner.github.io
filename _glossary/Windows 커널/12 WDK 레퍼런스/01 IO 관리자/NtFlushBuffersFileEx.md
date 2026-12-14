---
title: "NtFlushBuffersFileEx"
ko: "파일 버퍼 플러시(확장)"
kind: function
summary: "NtFlushBuffersFileEx 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[NtCreateFile]]", "[[NtOpenFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntflushbuffersfileex"
---

## 공식 설명

> Learn more about the NtFlushBuffersFileEx routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 8 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle returned by NtCreateFile or NtOpenFile for the file whose buffers will be flushed. | [[NtCreateFile]], [[NtOpenFile]] |
| `Flags` | in | Flush operation flags. *Flags* can be one of the following values: \| Value \| Meaning \| \| ----- \| ------- \| \| 0 (normal) \| File data and metadata in the file cache will be written, and the underlying storage is… |  |
| `Parameters` | in | Pointer to a block with additional parameters. |  |
| `ParametersSize` | in | The size, in bytes, of the block that *Parameters* point to. |  |
| `IoStatusBlock` | out | Address of the caller's I/O status block. |  |

## 반환값

NtFlushBuffersFileEx returns STATUS_SUCCESS or an appropriate NTSTATUS value, such as one of the following: | Return code | Description | | ----------- | ----------- | | STATUS_MEDIA_WRITE_PROTECTED | The file resides on a write-protected volume; this is an error code. | | STATUS_VOLUME_DISMOUNTED…

## 출처

- Microsoft Learn: [NtFlushBuffersFileEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntflushbuffersfileex)
