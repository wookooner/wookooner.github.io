---
title: "MmUnmapViewInSystemSpace"
ko: "시스템 공간 섹션 뷰 매핑 해제"
kind: function
summary: "MmUnmapViewInSystemSpace 함수에 대해 알아본다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
related: ["[[MmMapViewInSystemSpace]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmunmapviewinsystemspace"
---

## 공식 설명

> Learn more about: MmUnmapViewInSystemSpace function

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MappedBase` |  |  |  |

## 반환값

This function returns true if the map view operation was successful.

## 출처

- Microsoft Learn: [MmUnmapViewInSystemSpace](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmunmapviewinsystemspace)
