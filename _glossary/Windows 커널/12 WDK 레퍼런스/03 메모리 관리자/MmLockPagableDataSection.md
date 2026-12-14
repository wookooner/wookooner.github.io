---
title: "MmLockPagableDataSection"
ko: "페이지 가능 데이터 섹션 잠금"
kind: function
summary: "MmLockPagableDataSection 루틴은 드라이버 데이터의 섹션 전체를 시스템 공간에 잠근다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmlockpagabledatasection"
---

## 공식 설명

> The MmLockPagableDataSection routine locks an entire section of driver data into system space.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AddressWithinSection` | in | Specifies the symbolic address of one item of data within the pageable section. |  |

## 반환값

MmLockPagableDataSection returns an opaque value that identifies the section.

## 출처

- Microsoft Learn: [MmLockPagableDataSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmlockpagabledatasection)
