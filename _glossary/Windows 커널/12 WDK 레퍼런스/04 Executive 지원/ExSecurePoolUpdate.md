---
title: "ExSecurePoolUpdate"
ko: "보안 풀 할당 갱신"
kind: function
summary: "ExSecurePoolUpdate 함수는 보안 풀 할당의 내용을 갱신한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsecurepoolupdate"
---

## 공식 설명

> The ExSecurePoolUpdate function updates the contents of the secure pool allocation.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurePoolHandle` | in | Supplies the handle for the heap. |  |
| `Tag` | in | Supplies the tag for this allocation. |  |
| `Allocation` | in | Supplies a pointer to the allocation it wants to update. |  |
| `Cookie` | in | Supplies a cookie value used for identifying this allocation. |  |
| `Offset` | in | Supplies the offset into the buffer to be modified. |  |
| `Size` | in | Supplies size of the allocation. |  |
| `Buffer` | in | Supplies new contents of the secure pool block. |  |

## 반환값

Returns an NTSTATUS code.

## 출처

- Microsoft Learn: [ExSecurePoolUpdate](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsecurepoolupdate)
