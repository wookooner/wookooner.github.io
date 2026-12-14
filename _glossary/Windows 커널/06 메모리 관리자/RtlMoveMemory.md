---
title: "RtlMoveMemory"
ko: "겹침을 허용하는 메모리 이동"
kind: "function"
aliases: []
summary: "원본과 대상 메모리 범위가 겹칠 수 있는 경우에도 바이트를 올바르게 옮긴다."
defined_in: "Windows 메모리 지원"
related: ["[[RtlCopyMemory]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

원본과 대상 메모리 범위가 겹칠 수 있는 경우에도 바이트를 올바르게 옮긴다.

## 헷갈리는 점

겹치지 않는 범위를 전제로 쓰는 RtlCopyMemory와 계약이 다르다.

## 확인 방법

수집 문헌 113번(「Exploit Development: Leveraging Page Table Entries for Windows Kernel Exploitation」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).

## 공식 레퍼런스 (Microsoft Learn)

> The RtlMoveMemory routine copies the contents of a source memory block to a destination memory block, and supports overlapping source and destination memory blocks.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | A pointer to the destination memory block to copy the bytes to. |  |
| `Source` | in | A pointer to the source memory block to copy the bytes from. |  |
| `Length` | in | The number of bytes to copy from the source to the destination. |  |

### 출처

- Microsoft Learn: [RtlMoveMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlmovememory)
