---
title: "MmMapViewInSystemSpace"
ko: "시스템 공간에 섹션 뷰 매핑"
kind: function
summary: "MmMapViewInSystemSpace 함수는 지정한 섹션을 시스템의 주소 공간에 매핑한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
related: ["[[MmUnmapViewInSystemSpace]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsystemspace"
---

## 공식 설명

> The MmMapViewInSystemSpace function maps the specified section into the system's address space.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Section` |  |  |  |
| `MappedBase` |  |  |  |
| `ViewSize` |  |  |  |

## 반환값

This function returns true if the map view operation was successful.

## 출처

- Microsoft Learn: [MmMapViewInSystemSpace](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsystemspace)
