---
title: "ExCreateCallback"
ko: "콜백 객체 생성"
kind: function
summary: "ExCreateCallback 루틴은 호출자를 대신하여 새 콜백 객체를 만들거나 기존 콜백 객체를 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-excreatecallback"
---

## 공식 설명

> The ExCreateCallback routine either creates a new callback object or opens an existing callback object on behalf of the caller.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackObject` | out | A pointer to a location that receives a pointer to a callback object, which is an opaque, system structure. |  |
| `ObjectAttributes` | in | A pointer to an OBJECT_ATTRIBUTES structure that contains the callback object's attributes. |  |
| `Create` | in | Whether to create a callback object. |  |
| `AllowMultipleCallbacks` | in | Whether a newly created callback object should allow multiple registered callback routines. |  |

## 반환값

ExCreateCallback returns STATUS_SUCCESS if a callback object was opened or created.

## 출처

- Microsoft Learn: [ExCreateCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-excreatecallback)
