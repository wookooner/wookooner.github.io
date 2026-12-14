---
title: "KBUGCHECK_ADD_PAGES"
ko: "크래시 덤프 페이지 추가"
kind: struct
summary: "KBUGCHECK_ADD_PAGES 구조체는 KbCallbackAddPages 콜백 루틴이 크래시 덤프 파일에 쓸 드라이버 제공 데이터의 하나 이상의 페이지를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KBUGCHECK_REMOVE_PAGES]]", "[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_add_pages"
---

## 공식 설명

> The KBUGCHECK_ADD_PAGES structure describes one or more pages of driver-supplied data to be written by a KbCallbackAddPages callback routine to the crash dump file.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows Vista |

## 필드

- [[KBUGCHECK_ADD_PAGES.Context|Context]] — 콜백 전용 컨텍스트
- [[KBUGCHECK_ADD_PAGES.Flags|Flags]] — 페이지 추가 요청 플래그
- [[KBUGCHECK_ADD_PAGES.BugCheckCode|BugCheckCode]] — 버그 체크 코드
- [[KBUGCHECK_ADD_PAGES.Address|Address]] — 추가할 페이지 주소
- [[KBUGCHECK_ADD_PAGES.Count|Count]] — 추가할 페이지 수

## 출처

- Microsoft Learn: [KBUGCHECK_ADD_PAGES](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_add_pages)
