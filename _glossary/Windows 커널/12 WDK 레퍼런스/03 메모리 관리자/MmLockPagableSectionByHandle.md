---
title: "MmLockPagableSectionByHandle"
ko: "페이지 가능 섹션 잠금"
kind: function
summary: "MmLockPagableSectionByHandle 루틴은 섹션 핸들의 참조 횟수를 증가시켜 페이지 가능한 코드 또는 데이터 섹션을 시스템 메모리에 잠근다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmlockpagablesectionbyhandle"
---

## 공식 설명

> The MmLockPagableSectionByHandle routine locks a pageable code or data section into system memory by incrementing the reference count on the handle to the section.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ImageSectionHandle` | in | The handle to a pageable code or data section. |  |

## 출처

- Microsoft Learn: [MmLockPagableSectionByHandle](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmlockpagablesectionbyhandle)
