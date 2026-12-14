---
title: "MmUnlockPagableImageSection"
ko: "페이지 가능 섹션 잠금 해제"
kind: function
summary: "MmUnlockPagableImageSection 루틴은 MmLockPagableCodeSection, MmLockPagableDataSection 또는 MmLockPagableSectionByHandle로 시스템 공간에 잠갔던 드라이버 코드 또는 데이터 섹션을 해제하여 해당 섹션이 다시 페이지 아웃될 수 있게 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunlockpagableimagesection"
---

## 공식 설명

> The MmUnlockPagableImageSection routine releases a section of driver code or driver data, previously locked into system space with MmLockPagableCodeSection, MmLockPagableDataSection or MmLockPagableSectionByHandle, so the section can be paged out again.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ImageSectionHandle` | in | Specifies the handle returned by a call to MmLockPagableCodeSection or MmLockPagableDataSection. |  |

## 출처

- Microsoft Learn: [MmUnlockPagableImageSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunlockpagableimagesection)
