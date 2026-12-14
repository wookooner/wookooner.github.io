---
title: "MmMapMemoryDumpMdlEx"
ko: "MDL을 지정 가상 주소에 매핑"
kind: function
summary: "MmMapMemoryDumpMdlEx 함수는 MDL을 지정한 가상 주소에 매핑한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapmemorydumpmdlex"
---

## 공식 설명

> The MmMapMemoryDumpMdlEx function maps an MDL into a specified virtual address.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 2004 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Va` |  |  |  |
| `PageTotal` |  |  |  |
| `MemoryDumpMdl` |  |  |  |
| `Flags` |  |  |  |

## 반환값

This function returns NTSTATUS.

## 출처

- Microsoft Learn: [MmMapMemoryDumpMdlEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapmemorydumpmdlex)
