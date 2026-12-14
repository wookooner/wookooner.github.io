---
title: "ExSetResourceOwnerPointer"
ko: "리소스 소유자 포인터 설정"
kind: function
summary: "ExSetResourceOwnerPointer 루틴은 실행 리소스의 소유자 스레드 포인터를 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetresourceownerpointer"
---

## 공식 설명

> The ExSetResourceOwnerPointer routine sets the owner thread pointer for an executive resource.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out | A pointer to an executive resource owned by the current thread. |  |
| `OwnerPointer` | in | A pointer to an owner thread pointer of type ERESOURCE_THREAD (for additional requirements, see the following Remarks section). |  |

## 출처

- Microsoft Learn: [ExSetResourceOwnerPointer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetresourceownerpointer)
