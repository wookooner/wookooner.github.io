---
title: "ZwQueryEaFile"
ko: "파일 확장 특성 조회"
kind: function
summary: "ZwQueryEaFile 함수에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[확장 속성 (EA)]]", "[[ZwSetEaFile]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryeafile"
---

## 공식 설명

> Learn more about the ZwQueryEaFile function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | The handle for the file on which the operation is to be performed. |  |
| `IoStatusBlock` | out | A pointer to an IO_STATUS_BLOCK structure that receives the final completion status and other information about the requested operation. | [[IO_STATUS_BLOCK]] |
| `Buffer` | out | A pointer to a caller-supplied FILE_FULL_EA_INFORMATION-structured output buffer in which to return the file's EAs. | [[확장 속성 (EA)]] |
| `Length` | in | The length, in bytes, of the buffer that Buffer points to. |  |
| `ReturnSingleEntry` | in | Set to TRUE if ZwQueryEaFile should return only the first entry that it finds. |  |
| `EaList` | in, optional | A pointer to a caller-supplied FILE_GET_EA_INFORMATION-structured input buffer that specifies the EAs to be queried. |  |
| `EaListLength` | in | The length, in bytes, of the buffer that the EaList parameter points to. |  |
| `EaIndex` | in, optional | The index of the entry at which scanning the file's EA list should begin. |  |
| `RestartScan` | in | Set to TRUE if ZwQueryEaFile should begin the scan at the first entry in the file's EA list. |  |

## 반환값

ZwQueryEaFile returns STATUS_SUCCESS or an appropriate NTSTATUS value such as the following: | Return value | Description | | ------------ | ----------- | | STATUS_EAS_NOT_SUPPORTED | The file system doesn't support EAs.

## 출처

- Microsoft Learn: [ZwQueryEaFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwqueryeafile)
