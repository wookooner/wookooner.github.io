---
title: "IoBuildPartialMdl"
ko: "부분 MDL 생성"
kind: function
summary: "IoBuildPartialMdl 루틴은 기존 MDL이 설명하는 버퍼의 일부를 나타내는 새 메모리 디스크립터 리스트(MDL)를 만든다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[MmGetSystemAddressForMdlSafe]]", "[[MmPrepareMdlForReuse]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildpartialmdl"
---

## 공식 설명

> The IoBuildPartialMdl routine builds a new memory descriptor list (MDL) that represents part of a buffer that is described by an existing MDL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SourceMdl` | in | A pointer to an MDL that describes the original buffer, of which a subrange is to be mapped. |  |
| `TargetMdl` | in, out | A pointer to a caller-allocated MDL. |  |
| `VirtualAddress` | in | A pointer to the base virtual address for the subrange to be described by the TargetMdl. |  |
| `Length` | in | Specifies the length, in bytes, to be mapped by the TargetMdl. |  |

## 출처

- Microsoft Learn: [IoBuildPartialMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildpartialmdl)
