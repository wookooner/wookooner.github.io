---
title: "MmCanFileBeTruncated"
ko: "파일 잘라내기 가능 여부"
kind: function
summary: "MmCanFileBeTruncated 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
related: ["[[MmFlushImageSection]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmcanfilebetruncated"
---

## 공식 설명

> Learn more about the MmCanFileBeTruncated function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionPointer` | in | Pointer to a structure that contains the file object's section object pointers. |  |
| `NewFileSize` | in, optional | Pointer to a variable that specifies the size in bytes to which the file is to be truncated. |  |

## 반환값

MmCanFileBeTruncated returns TRUE if the file can be truncated; FALSE otherwise.

## 출처

- Microsoft Learn: [MmCanFileBeTruncated](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmcanfilebetruncated)
