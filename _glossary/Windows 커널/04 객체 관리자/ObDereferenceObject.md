---
title: "ObDereferenceObject"
ko: "객체 참조 내리기"
kind: function
aliases: ["ObfDereferenceObject"]
summary: "객체 참조 카운트를 하나 내리는 함수. 0이 되면 객체가 해제된다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[Reference count]]", "[[ObReferenceObjectByHandle]]", "[[Use-after-free]]"]
status: draft
---

## 어떻게 쓰이나

- 참조를 올린 함수([[ObReferenceObjectByHandle]], `ObReferenceObject`, [[PsLookupProcessByProcessId]] 등)와 **정확히 짝**을 맞춰 부른다.
- 매크로 `ObDereferenceObject(obj)` → 내부 `ObfDereferenceObject`.

## 헷갈리는 점

- 짝이 안 맞는 dereference는 [[Use-after-free]]의 대표 원인이다(에러 경로에서 두 번 부르는 실수 등).
- 참조를 올리지 않는 함수([[PsGetCurrentProcess]])로 얻은 포인터에 부르면 안 된다.

## 공식 레퍼런스 (Microsoft Learn)

> The ObDereferenceObject routine decrements the given object's reference count and performs retention checks.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `a` | in | Pointer to the object's body. |  |

### 출처

- Microsoft Learn: [ObDereferenceObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obdereferenceobject)
