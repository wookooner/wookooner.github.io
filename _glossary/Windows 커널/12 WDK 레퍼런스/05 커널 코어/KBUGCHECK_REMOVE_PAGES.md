---
title: "KBUGCHECK_REMOVE_PAGES"
ko: "크래시 덤프 페이지 제거"
kind: struct
summary: "KBUGCHECK_REASON_CALLBACK_ROUTINE 콜백 루틴이 크래시 덤프 파일에서 제거할 드라이버 제공 데이터의 하나 이상의 페이지를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KBUGCHECK_ADD_PAGES]]", "[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_remove_pages"
---

## 공식 설명

> Describes one or more pages of driver-supplied data to be removed from the crash dump file by a KBUGCHECK_REASON_CALLBACK_ROUTINE callback routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows Vista |

## 필드

- [[KBUGCHECK_REMOVE_PAGES.Context|Context]] — 콜백 전용 컨텍스트
- [[KBUGCHECK_REMOVE_PAGES.Flags|Flags]] — 페이지 제거 요청 플래그
- [[KBUGCHECK_REMOVE_PAGES.BugCheckCode|BugCheckCode]] — 버그 체크 코드
- [[KBUGCHECK_REMOVE_PAGES.Address|Address]] — 제거할 페이지 주소
- [[KBUGCHECK_REMOVE_PAGES.Count|Count]] — 제거할 페이지 수

## 출처

- Microsoft Learn: [KBUGCHECK_REMOVE_PAGES](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_remove_pages)
