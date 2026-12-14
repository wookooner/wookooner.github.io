---
title: "MmFlushImageSection"
ko: "이미지 섹션 플러시"
kind: function
summary: "MmFlushImageSection 루틴은 파일의 이미지 섹션을 플러시한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmflushimagesection"
---

## 공식 설명

> The MmFlushImageSection routine flushes the image section for a file.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionObjectPointer` |  |  |  |
| `FlushType` | in | Specifies the reason for the flush operation. |  |

## 반환값

MmFlushImageSection returns TRUE if the flush operation is successful, or if no image section exists for the file; otherwise MmFlushImageSection returns FALSE.

## 출처

- Microsoft Learn: [MmFlushImageSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmflushimagesection)
