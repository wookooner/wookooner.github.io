---
title: "ExCreatePool"
ko: "풀 인스턴스 생성"
kind: function
summary: "요청한 유형의 풀 인스턴스를 생성한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAllocatePool2]]", "[[ExFreePool2]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-excreatepool"
---

## 공식 설명

> Creates a pool instance of the requested type.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Flags` | in | \| Value \| Description \| \|-------\|-------------\| \| POOL_CREATE_FLG_SECURE_POOL \| Creates a secure pool instance. |  |
| `Tag` | in |  |  |
| `Params` | in, optional |  |  |
| `PoolHandle` | out |  |  |

## 반환값

Returns an NTSTATUS value such as one of the following values. | Return code | Description | |-------------|-------------| | STATUS_SUCCESS | Pool created successfully and PoolHandle is valid. | | STATUS_INVALID_PARAMETER_1 | Pool type specification in Flags was invalid. | |…

## 출처

- Microsoft Learn: [ExCreatePool](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-excreatepool)
