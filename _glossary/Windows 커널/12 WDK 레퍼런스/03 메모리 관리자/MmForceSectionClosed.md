---
title: "MmForceSectionClosed"
ko: "섹션 강제 닫기"
kind: function
summary: "MmForceSectionClosed 루틴은 더 이상 사용되지 않는 파일의 데이터 및 이미지 섹션을 삭제한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosed"
---

## 공식 설명

> The MmForceSectionClosed routine deletes the data and image sections for a file that is no longer in use.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionObjectPointer` | in | A pointer to a structure that contains the file object's section object pointers. |  |
| `DelayClose` | in | A Boolean value that specifies whether the section is subsequently deleted if MmForceSectionClosed cannot delete the section synchronously (that is, prior to MmForceSectionClosed returning). |  |

## 반환값

MmForceSectionClosed returns TRUE if the sections were successfully deleted or no sections were found, FALSE otherwise.

## 출처

- Microsoft Learn: [MmForceSectionClosed](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosed)
