---
title: "MmAdvanceMdl"
ko: "MDL 시작 위치 전진"
kind: function
summary: "MmAdvanceMdl 루틴은 MDL의 가상 메모리 범위 시작 위치를 지정한 바이트 수만큼 앞으로 이동시킨다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmadvancemdl"
---

## 공식 설명

> The MmAdvanceMdl routine advances the beginning of an MDL's virtual memory range by the specified number of bytes.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mdl` | in, out | Specifies the MDL to advance. |  |
| `NumberOfBytes` | in | Specifies the number of bytes to advance the beginning of the MDL. |  |

## 반환값

MmAdvanceMdl returns an NTSTATUS code.

## 출처

- Microsoft Learn: [MmAdvanceMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmadvancemdl)
