---
title: "MmForceSectionClosedEx"
ko: "섹션 강제 닫기(확장)"
kind: function
summary: "MmForceSectionClosedEx 함수는 섹션 객체 포인터를 검사한다. 포인터가 NULL이면 추가 동작 없이 TRUE 값을 반환한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosedex"
---

## 공식 설명

> The MmForceSectionClosedEx function examines the section object pointers.  If they are NULL, no further action is taken and the value TRUE is returned.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.exe |
| 최소 지원 | Windows 10 (Version 1803) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionObjectPointer` |  |  |  |
| `ForceCloseFlags` |  | Contains one of the following flags: * MM_FORCE_CLOSED_LATER_OK if the section should be marked for immediate closing in the event that the section cannot be closed due to outstanding references. * MM_FORCE_CLOSED_DATA… |  |

## 반환값

This function returns TRUE if the segment was deleted and the file closed or no segment was located.

## 출처

- Microsoft Learn: [MmForceSectionClosedEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosedex)
