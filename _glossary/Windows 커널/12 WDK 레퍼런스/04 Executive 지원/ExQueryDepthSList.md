---
title: "ExQueryDepthSList"
ko: "SList 항목 수 조회"
kind: function
summary: "ExQueryDepthSList 루틴은 지정한 순서가 있는 단일 연결 리스트에 현재 있는 항목의 수를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exquerydepthslist"
---

## 공식 설명

> The ExQueryDepthSList routine returns the number of entries currently in a given sequenced singly linked list.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SListHead` | in | A pointer to the SLIST_HEADER structure that serves as the header for the sequenced singly linked list. |  |

## 반환값

ExQueryDepthSList returns the current number of entries in the list.

## 출처

- Microsoft Learn: [ExQueryDepthSList](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exquerydepthslist)
