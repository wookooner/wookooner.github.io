---
title: "IoAdjustPagingPathCount"
ko: "페이징 경로 카운트 조정"
kind: function
summary: "IoAdjustPagingPathCount 루틴은 호출자가 제공한 페이지 파일 카운터를 원자적 작업으로 증가 또는 감소시킨다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioadjustpagingpathcount"
---

## 공식 설명

> The IoAdjustPagingPathCount routine increments or decrements a caller-supplied page-file counter as an atomic operation.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `_count_` | in | Pointer to a caller-supplied variable that contains a counter. |  |
| `_paging_` | in | Specifies whether the counter is to be incremented or decremented. |  |

## 출처

- Microsoft Learn: [IoAdjustPagingPathCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioadjustpagingpathcount)
