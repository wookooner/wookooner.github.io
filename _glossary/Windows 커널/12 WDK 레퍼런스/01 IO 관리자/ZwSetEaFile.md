---
title: "ZwSetEaFile"
ko: "파일 확장 특성 설정"
kind: function
summary: "ZwSetEaFile 함수에 대한 설명이다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[확장 속성 (EA)]]", "[[IoCheckEaBufferValidity]]", "[[ZwQueryEaFile]]", "[[IO_STATUS_BLOCK]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwseteafile"
---

## 공식 설명

> Learn more about the ZwSetEaFile function.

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
| `Buffer` | in | A pointer to a caller-supplied FILE_FULL_EA_INFORMATION-structured input buffer that contains the new EAs that will replace the EAs currently associated with the file. | [[확장 속성 (EA)]] |
| `Length` | in | Length, in bytes, of the buffer that the Buffer parameter points to. |  |

## 반환값

ZwSetEaFile returns STATUS_SUCCESS or an appropriate NTSTATUS value such as the following: | Return value | Description | | ------------ | ----------- | | STATUS_EA_LIST_INCONSISTENT | The EA list that Buffer points to isn't formatted correctly.

## 출처

- Microsoft Learn: [ZwSetEaFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwseteafile)
